"""Real process tests. Isolated ports, socket, certificates, config and child PIDs only."""
import base64
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest

from rotator import new_viewer_record

ROOT = Path(__file__).resolve().parents[1]
CADDY = os.environ.get("CADDY_BIN") or shutil.which("caddy")


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for(check, timeout=12):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            result = check()
            if result:
                return result
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(0.05)
    raise AssertionError("isolated test service did not become ready")


@unittest.skipUnless(CADDY, "install Caddy or set CADDY_BIN to run real integration tests")
class CaddyTests(unittest.TestCase):
    def test_http_lifecycle(self):
        self.exercise(tls=False)

    @unittest.skipUnless(shutil.which("openssl"), "openssl is required for the isolated TLS test")
    def test_https_lifecycle(self):
        self.exercise(tls=True)

    def exercise(self, tls):
        processes, captured, secret_values = [], [], []
        with tempfile.TemporaryDirectory(prefix="rotation-") as directory:
            root = Path(directory)
            root.chmod(0o700)
            viewer_password = secrets.token_urlsafe(24)
            secret_values.append(viewer_password)
            verifier = root / "viewer.json"
            verifier.write_text(json.dumps(new_viewer_record(viewer_password)))
            verifier.chmod(0o600)
            uds = root / "auth.sock"
            protected_port, display_port = free_port(), free_port()
            while protected_port == display_port:
                display_port = free_port()
            config = (ROOT / "config/Caddyfile.local").read_text()
            config = config.replace("/run/rotating-password/auth.sock", str(uds))
            config = config.replace(":9180", ":" + str(protected_port)).replace(":9181", ":" + str(display_port))
            # Assert credentials are removed before a downstream handler can see them.
            config = config.replace(
                'respond "Protected page. Authentication succeeded." 200',
                'respond "Auth={http.request.header.Authorization}|Cookie={http.request.header.Cookie}|Proxy={http.request.header.Proxy-Authorization}|User={http.request.header.Remote-User}" 200',
            )
            context = None
            if tls:
                cert, key = root / "cert.pem", root / "key.pem"
                subprocess.run([
                    "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", str(key), "-out", str(cert), "-days", "1",
                    "-subj", "/CN=localhost", "-addext",
                    "subjectAltName=DNS:localhost,IP:127.0.0.1",
                ], check=True, capture_output=True)
                key.chmod(0o600)
                config = config.replace("http://127.0.0.1:", "https://127.0.0.1:")
                config = config.replace("bind 127.0.0.1", "bind 127.0.0.1\n\ttls " + str(cert) + " " + str(key))
                context = ssl.create_default_context(cafile=str(cert))
            config_path = root / "Caddyfile"
            config_path.write_text(config)
            environment = dict(os.environ, XDG_DATA_HOME=str(root / "data"), XDG_CONFIG_HOME=str(root / "config"))

            def launch_auth():
                child = subprocess.Popen([
                    sys.executable, str(ROOT / "rotator.py"), "serve", "--socket", str(uds),
                    "--viewer-hash", str(verifier), "--interval", "6",
                ], cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                processes.append(child)
                return child

            def request(port, path="/", credentials=None, extra=None, method="GET"):
                connection = (
                    http.client.HTTPSConnection("127.0.0.1", port, context=context, timeout=6)
                    if tls else http.client.HTTPConnection("127.0.0.1", port, timeout=6)
                )
                headers = dict(extra or {})
                if credentials is not None:
                    token = base64.b64encode((credentials[0] + ":" + credentials[1]).encode()).decode()
                    headers["Authorization"] = "Basic " + token
                    secret_values.append(token)
                try:
                    connection.request(method, path, headers=headers)
                    response = connection.getresponse()
                    return response.status, {k.lower(): v for k, v in response.getheaders()}, response.read()
                finally:
                    connection.close()

            def stop(child):
                if child.poll() is None:
                    child.terminate()
                try:
                    out, err = child.communicate(timeout=10)
                except subprocess.TimeoutExpired:
                    child.kill()
                    out, err = child.communicate(timeout=5)
                captured.extend([out, err])

            try:
                checked = subprocess.run([CADDY, "validate", "--config", str(config_path), "--adapter", "caddyfile"],
                                         capture_output=True, env=environment)
                self.assertEqual(checked.returncode, 0, "isolated Caddy configuration did not validate: " + checked.stderr.decode()[:2000])
                backend = launch_auth()
                wait_for(lambda: uds.exists())
                self.assertEqual(uds.stat().st_mode & 0o777, 0o660)
                limits = Path("/proc/" + str(backend.pid) + "/limits").read_text()
                core_line = next(line for line in limits.splitlines() if line.startswith("Max core file size"))
                self.assertEqual(core_line.split()[4:6], ["0", "0"])
                proxy = subprocess.Popen([CADDY, "run", "--config", str(config_path), "--adapter", "caddyfile"],
                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environment)
                processes.append(proxy)
                wait_for(lambda: request(display_port)[0] == 401)
                self.assertEqual(request(protected_port)[0], 401)
                unauthorized = request(display_port, "/api/current")
                self.assertEqual(unauthorized[0], 401)
                self.assertIn("no-store", unauthorized[1]["cache-control"])
                owner = ("viewer", viewer_password)
                for path in ("/verify", "/healthz", "/%76erify", "/missing"):
                    self.assertEqual(request(display_port, path, owner)[0], 404)

                current = request(display_port, "/api/current", owner)
                self.assertEqual(current[0], 200)
                self.assertIn("no-store", current[1]["cache-control"])
                data = json.loads(current[2])
                if data["expires_in_ms"] < 4000:
                    time.sleep(data["expires_in_ms"] / 1000 + 0.1)
                    data = json.loads(request(display_port, "/api/current", owner)[2])
                old = data["password"]
                secret_values.append(old)
                credential = ("guest", old)
                status, headers, body = request(protected_port, credentials=credential, extra={
                    "Cookie": "sentinel-cookie", "Proxy-Authorization": "sentinel-proxy", "Remote-User": "administrator"
                })
                self.assertEqual(status, 200)
                self.assertEqual(body, b"Auth=|Cookie=|Proxy=|User=")
                self.assertIn("no-store", headers["cache-control"])
                self.assertEqual(request(protected_port, credentials=owner)[0], 401)
                self.assertEqual(request(display_port, "/api/current", credential)[0], 401)
                self.assertEqual(request(protected_port, extra={"Remote-User": "guest"})[0], 401)
                self.assertEqual(request(protected_port, extra={"Authorization": "Basic !!!"})[0], 401)
                self.assertEqual(request(display_port, "/api/current", owner, method="POST")[0], 405)
                # A second process cannot create another rotation state on this socket.
                duplicate = launch_auth()
                duplicate.wait(timeout=10)
                self.assertNotEqual(duplicate.returncode, 0)

                # Expiry is checked per request even if no refresh reaches the display.
                time.sleep(data["expires_in_ms"] / 1000 + 0.15)
                self.assertEqual(request(protected_port, credentials=credential)[0], 401)
                new_data = json.loads(request(display_port, "/api/current", owner)[2])
                fresh = new_data["password"]
                secret_values.append(fresh)
                self.assertTrue(fresh != old)
                self.assertEqual(request(protected_port, credentials=("guest", fresh))[0], 200)

                # A stopped/crashed gateway cannot leave the protected page open.
                stop(backend)
                self.assertEqual(request(protected_port, credentials=("guest", fresh))[0], 503)
                self.assertEqual(request(display_port, "/api/current", owner)[0], 503)
                backend = launch_auth()
                wait_for(lambda: request(display_port, "/api/current", owner)[0] == 200)
                self.assertEqual(request(protected_port, credentials=("guest", fresh))[0], 401)
                recovered = json.loads(request(display_port, "/api/current", owner)[2])
                secret_values.append(recovered["password"])
                self.assertEqual(request(protected_port, credentials=("guest", recovered["password"]))[0], 200)
            finally:
                for child in reversed(processes):
                    stop(child)
            logs = b"\n".join(captured)
            self.assertTrue(all(value.encode() not in logs for value in secret_values),
                            "credential appeared in captured process output")
