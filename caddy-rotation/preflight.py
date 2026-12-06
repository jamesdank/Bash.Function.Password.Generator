#!/usr/bin/env python3
"""Read-only checks. Does not reload, start, stop, or contact a Caddy admin API."""
import argparse
import hashlib
import importlib.metadata
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time


def parse_caddy_version(value):
    match = re.match(r"^v?(\d+)\.(\d+)\.(\d+)(?:\s|$)", value.strip())
    if not match:
        raise ValueError("a stable, identifiable Caddy release is required")
    return tuple(map(int, match.groups()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--caddy", default=shutil.which("caddy") or "caddy")
    parser.add_argument("--config", default=str(Path(__file__).parent / "config" / "Caddyfile.local"))
    args = parser.parse_args()
    if sys.version_info < (3, 11) or not hasattr(time, "CLOCK_BOOTTIME"):
        raise SystemExit("Linux, Python 3.11+, and CLOCK_BOOTTIME are required.")
    if not hasattr(hashlib, "scrypt"):
        raise SystemExit("This Python/OpenSSL build does not provide scrypt.")
    print("Python:", sys.version.split()[0])
    print("Uvicorn:", importlib.metadata.version("uvicorn"))
    print("h11:", importlib.metadata.version("h11"))
    result = subprocess.run([args.caddy, "version"], check=True, text=True, capture_output=True)
    version = parse_caddy_version(result.stdout)
    if version < (2, 6, 2):
        raise SystemExit("Compatibility floor: Caddy 2.6.2. Upgrade before using this prototype.")
    print("Caddy:", ".".join(map(str, version)))
    print("Native authentication directive:", "basicauth" if version < (2, 8, 0) else "basic_auth")
    print("This prototype uses forward_auth and needs neither native directive.")
    if version < (2, 11, 9):
        print("Older Caddy build: syntax compatibility is not a security-support guarantee; check vendor security maintenance.")
    modules = subprocess.run([args.caddy, "list-modules"], check=True, capture_output=True, text=True).stdout
    for module in ("http.handlers.reverse_proxy", "http.handlers.headers", "http.handlers.static_response"):
        if module not in modules.splitlines():
            raise SystemExit("Required standard Caddy module is absent: " + module)
    subprocess.run([args.caddy, "validate", "--config", str(Path(args.config).resolve()),
                    "--adapter", "caddyfile"], check=True)
    print("Configuration validates. No running Caddy service was changed.")


if __name__ == "__main__":
    main()
