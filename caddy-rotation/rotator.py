#!/usr/bin/env python3
"""Single-process, Unix-socket-only rotating Basic auth gateway. MIT license."""
from __future__ import annotations

import argparse
import asyncio
import base64
import binascii
import fcntl
import getpass
import hashlib
import hmac
import json
import logging
import math
import os
from pathlib import Path
import resource
import secrets
import socket
import stat
import string
import sys
import threading
import time

SYMBOLS = "!#$%&()*+,-./:;<=>?@[]^_{|}~"
GROUPS = (string.ascii_uppercase, string.ascii_lowercase, string.digits, SYMBOLS)
ALPHABET = "".join(GROUPS)
SCRYPT = dict(n=32768, r=8, p=3, dklen=32, maxmem=64 * 1024 * 1024)
HEADERS = {
    "cache-control": "no-store, max-age=0",
    "pragma": "no-cache",
    "expires": "0",
    "referrer-policy": "no-referrer",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "cross-origin-resource-policy": "same-origin",
    "content-security-policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    ),
}


def boot_clock() -> float:
    # CLOCK_BOOTTIME includes suspend and cannot be reset by NTP/date changes.
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def generate_password() -> str:
    # Rejection sampling is uniform over 40-character strings satisfying policy.
    while True:
        value = "".join(secrets.choice(ALPHABET) for _ in range(40))
        if all(any(c in group for c in value) for group in GROUPS):
            return value


class Rotation:
    def __init__(self, interval=300.0, clock=boot_clock, generator=generate_password):
        if not math.isfinite(interval) or not 1 <= interval <= 86400:
            raise ValueError("interval must be between 1 and 86400 seconds")
        self.interval, self.clock, self.generator = interval, clock, generator
        self.lock = threading.RLock()
        self.started = self.last_seen = clock()
        self.deadline = self.started + interval
        self.password = generator()
        self.digest = hashlib.sha256(self.password.encode("ascii")).digest()
        self.boot_id = secrets.token_hex(8)
        self.generation = 1

    def _advance(self):
        now = self.clock()
        if not math.isfinite(now) or now < self.last_seen:
            raise RuntimeError("clock unavailable")
        self.last_seen = now
        if now >= self.deadline:
            # Generate before committing; RNG failure never authenticates stale state.
            value = self.generator()
            if hmac.compare_digest(value, self.password):
                raise RuntimeError("random generator repeated its previous output")
            digest = hashlib.sha256(value.encode("ascii")).digest()
            steps = int((now - self.deadline) // self.interval) + 1
            self.deadline += steps * self.interval
            self.password, self.digest = value, digest
            self.generation += steps
        return now

    def tick(self):
        with self.lock:
            self._advance()

    def current(self):
        with self.lock:
            now = self._advance()
            return {
                "username": "guest",
                "password": self.password,
                "generation": self.boot_id + "-" + str(self.generation),
                "expires_in_ms": max(0, int((self.deadline - now) * 1000)),
            }

    def verify(self, username: bytes, password: bytes) -> bool:
        with self.lock:
            self._advance()
            valid_user = hmac.compare_digest(username, b"guest")
            valid_password = hmac.compare_digest(hashlib.sha256(password).digest(), self.digest)
            return valid_user & valid_password


def parse_basic(headers):
    values = [v for k, v in headers if k.lower() == b"authorization"]
    if len(values) != 1 or len(values[0]) > 1024:
        return None
    parts = values[0].split()
    if len(parts) != 2 or parts[0].lower() != b"basic":
        return None
    try:
        decoded = base64.b64decode(parts[1], validate=True)
    except (binascii.Error, ValueError):
        return None
    if b":" not in decoded or any(c < 32 or c == 127 for c in decoded):
        return None
    username, password = decoded.split(b":", 1)
    return username, password


def new_viewer_record(password: str):
    if not 20 <= len(password) <= 128 or not all(32 <= ord(c) <= 126 for c in password):
        raise ValueError("use 20-128 printable ASCII characters for the viewer passphrase")
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("ascii"), salt=salt, **SCRYPT)
    return {"version": 1, "salt": salt.hex(), "digest": digest.hex()}


class ViewerAuth:
    def __init__(self, record):
        if set(record) != {"version", "salt", "digest"} or record["version"] != 1:
            raise ValueError("invalid viewer verifier")
        self.salt = bytes.fromhex(record["salt"])
        self.digest = bytes.fromhex(record["digest"])
        if len(self.salt) != 16 or len(self.digest) != 32:
            raise ValueError("invalid viewer verifier")

    def verify(self, username, password):
        # Fixed parameters: a credential file cannot supply excessive KDF costs.
        digest = hashlib.scrypt(password, salt=self.salt, **SCRYPT)
        return hmac.compare_digest(username, b"viewer") & hmac.compare_digest(digest, self.digest)


def read_viewer_file(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_size > 4096:
            raise ValueError("viewer verifier must be a private regular file")
        if info.st_uid not in (0, os.getuid()):
            raise ValueError("viewer verifier has an unexpected owner")
        return ViewerAuth(json.loads(os.read(fd, 4096)))
    finally:
        os.close(fd)


class Bucket:
    """Global bounded work budget for this small, private prototype."""
    def __init__(self, capacity, rate, clock=boot_clock):
        self.capacity, self.rate, self.clock = capacity, rate, clock
        self.tokens, self.updated = float(capacity), clock()
        self.lock = threading.Lock()

    def take(self):
        with self.lock:
            now = self.clock()
            self.tokens = min(self.capacity, self.tokens + max(0, now - self.updated) * self.rate)
            self.updated = now
            if self.tokens < 1:
                return False
            self.tokens -= 1
            return True


class App:
    def __init__(self, rotation, viewer):
        self.rotation, self.viewer = rotation, viewer
        self.viewer_budget = Bucket(20, 2)
        self.guest_budget = Bucket(100, 25)
        self.kdf_slots = asyncio.Semaphore(2)
        static = Path(__file__).with_name("static")
        self.assets = {
            "/": ("text/html; charset=utf-8", (static / "index.html").read_bytes()),
            "/app.js": ("text/javascript; charset=utf-8", (static / "app.js").read_bytes()),
            "/style.css": ("text/css; charset=utf-8", (static / "style.css").read_bytes()),
        }

    async def response(self, send, status, body=b"", content_type="text/plain; charset=utf-8", extra=None):
        headers = dict(HEADERS)
        headers.update({"content-type": content_type, "content-length": str(len(body))})
        headers.update(extra or {})
        await send({"type": "http.response.start", "status": status,
                    "headers": [(k.encode("ascii"), v.encode("ascii")) for k, v in headers.items()]})
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return
        try:
            await self.handle(scope, send)
        except Exception:
            # Never format exceptions, URLs, request headers, or credential values.
            await self.response(send, 503, b"Authentication temporarily unavailable.\n")

    async def handle(self, scope, send):
        if scope["method"] != "GET":
            return await self.response(send, 405, b"GET only.\n", extra={"allow": "GET"})
        if scope.get("query_string"):
            return await self.response(send, 400, b"Query strings are not accepted.\n")
        path = scope["path"]
        headers = scope.get("headers", [])
        if any(k.lower() == b"sec-fetch-site" and v == b"cross-site" for k, v in headers):
            return await self.response(send, 403, b"Cross-site request denied.\n")
        if path == "/healthz":
            self.rotation.tick()
            return await self.response(send, 200, b"ok\n")
        if path not in (*self.assets, "/api/current", "/verify"):
            return await self.response(send, 404, b"Not found.\n")
        credentials = parse_basic(headers)
        realm = "rotating-site" if path == "/verify" else "password-display"
        challenge = {"www-authenticate": 'Basic realm="' + realm + '", charset="UTF-8"'}
        if credentials is None:
            return await self.response(send, 401, b"Authentication required.\n", extra=challenge)
        if path == "/verify":
            if not self.guest_budget.take():
                return await self.response(send, 429, b"Try again shortly.\n", extra={"retry-after": "1"})
            if not self.rotation.verify(*credentials):
                return await self.response(send, 401, b"Authentication required.\n", extra=challenge)
            return await self.response(send, 204)
        if not self.viewer_budget.take():
            return await self.response(send, 429, b"Try again shortly.\n", extra={"retry-after": "1"})
        async with self.kdf_slots:
            authorized = await asyncio.to_thread(self.viewer.verify, *credentials)
        if not authorized:
            return await self.response(send, 401, b"Authentication required.\n", extra=challenge)
        if path == "/api/current":
            # Snapshot after expensive owner authentication, under the same lock as /verify.
            body = json.dumps(self.rotation.current(), separators=(",", ":")).encode("utf-8")
            return await self.response(send, 200, body, "application/json")
        content_type, body = self.assets[path]
        return await self.response(send, 200, body, content_type)


def setup_viewer(path):
    first = getpass.getpass("New viewer passphrase (20-128 characters): ")
    second = getpass.getpass("Repeat viewer passphrase: ")
    if not hmac.compare_digest(first.encode(), second.encode()):
        raise ValueError("passphrases do not match")
    record = new_viewer_record(first)
    # Exclusive creation prevents accidental overwrite and symlink following.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(record, stream)
        stream.write("\n")
    print("Viewer verifier created. Username: viewer.")


def serve(socket_path, viewer_path, interval):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    import uvicorn
    path = Path(socket_path)
    parent = path.parent.stat()
    if parent.st_uid != os.getuid() or stat.S_IMODE(parent.st_mode) & 0o027:
        raise ValueError("socket directory must be owned by service user, with mode 0750 or stricter")
    lockfd = os.open(str(path) + ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lockfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # Only a process holding this lock may replace a stale socket.
        if path.exists() or path.is_symlink():
            if not stat.S_ISSOCK(path.lstat().st_mode):
                raise ValueError("refusing to replace non-socket")
            path.unlink()
        viewer = read_viewer_file(viewer_path)
        rotation = Rotation(interval)
        app = App(rotation, viewer)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.bind(str(path))
            os.chmod(path, 0o660)
            sock.listen(32)
            stop = threading.Event()

            def ticker():
                while not stop.wait(0.5):
                    try:
                        rotation.tick()
                    except Exception:
                        pass  # Request path also checks expiry and fails closed.

            thread = threading.Thread(target=ticker, daemon=True)
            thread.start()
            # Prevent framework exception/access logs from ever serializing credentials.
            logging.disable(logging.CRITICAL)
            config = uvicorn.Config(
                app, interface="asgi3", loop="asyncio", http="h11", ws="none",
                workers=1, lifespan="off", access_log=False, log_config=None,
                log_level="critical", server_header=False, date_header=False,
                proxy_headers=False, limit_concurrency=16, backlog=32,
                timeout_keep_alive=2, timeout_graceful_shutdown=3,
                h11_max_incomplete_event_size=8192,
            )
            print("Rotation gateway starting on its private socket.", flush=True)
            try:
                uvicorn.Server(config).run(sockets=[sock])
            finally:
                stop.set()
                thread.join(timeout=2)
        finally:
            sock.close()
            path.unlink(missing_ok=True)
    finally:
        os.close(lockfd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    setup = sub.add_parser("setup-viewer")
    setup.add_argument("--output", required=True)
    server = sub.add_parser("serve")
    server.add_argument("--socket", required=True)
    server.add_argument("--viewer-hash", required=True)
    server.add_argument("--interval", type=float, default=300)
    args = parser.parse_args()
    try:
        if sys.version_info < (3, 11) or not hasattr(time, "CLOCK_BOOTTIME"):
            raise ValueError("Linux with Python 3.11+ and CLOCK_BOOTTIME is required")
        if args.command == "setup-viewer":
            setup_viewer(args.output)
        else:
            serve(args.socket, args.viewer_hash, args.interval)
    except (Exception, KeyboardInterrupt):
        # Deliberately no user-controlled exception details or traceback.
        print("Startup/setup failed. Check paths, permissions, dependency versions, and the single-instance lock.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
