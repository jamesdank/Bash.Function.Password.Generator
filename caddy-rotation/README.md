# Caddy rotating-password prototype

A private webpage displays a 40-character password that changes every 300 seconds. Caddy checks that password before serving a separate demonstration webpage. The original Bash function remains available at the repository root.

This is an isolated, single-host prototype. It does not edit, reload, stop or replace an existing Caddy service. Default listeners are **127.0.0.1:9180** (protected page) and **127.0.0.1:9181** (password display). The Python service only listens on a permission-restricted Unix socket.

## Design decision

| Approach | Rotation and synchronization | Privilege and operating cost | Decision |
| --- | --- | --- | --- |
| Native Caddy Basic auth plus a reload every five minutes | Generate a password, bcrypt-hash it, validate and reload a candidate configuration, then publish the corresponding display state. Caddy can switch its own config atomically, but the browser/display is a separate participant; failed or concurrent reloads require durable reconciliation. | A privileged broker needs narrowly controlled access to Caddy configuration or its admin API. Repeated configuration provisioning and bcrypt work. | Feasible, but excessive machinery for this prototype. |
| Caddy forward_auth to a Python gateway | Display and validation use the same in-memory state and lock. Every request checks its deadline; there is no old-password grace period. | One local Unix-socket auth request per protected request. Python has no Caddy admin access, sudo, configuration-writing permission, or Internet socket. Gateway outage denies access. | **Selected.** |

This still implements HTTP Basic Authentication on the protected page: username **guest**, password supplied by the display, and an HTTP 401 challenge. Caddy delegates the credential decision to Python instead of storing a changing password hash in its native authentication module.

The display independently requires username **viewer** and a separate, long passphrase. A guest credential cannot open the display; a viewer credential cannot open the protected page.

## Security and timing contract

- Exactly 40 printable ASCII characters, with at least one uppercase letter, lowercase letter, digit and symbol. Python secrets uses operating-system cryptographic randomness. Rejection sampling guarantees the character classes without predictable positions.
- Windows begin at gateway startup and last 300 seconds by default. Linux CLOCK_BOOTTIME includes system suspend and is unaffected by wall-clock/NTP changes. A background tick refreshes state; every display/auth request also checks expiry, so timer delays cannot extend a password's validity.
- At the deadline, a new authentication decision rejects the previous password. No grace window, previous-password fallback, cookie session, or Caddy authentication cache is used.
- Display snapshots and checks share one process and one lock. A socket lock rejects a second instance. Do not run multiple workers, load-balanced replicas, or another independent copy for the same protected site.
- Restarting the gateway intentionally creates a fresh password and invalidates the former one immediately on subsequent requests. No rotating password or rotation state is written to disk by the gateway. Core dumps are disabled even during the foreground trial; process memory and swap still require a trusted host.
- A SHA-256 digest is used to compare the high-entropy generated password with constant-time digest comparison. The current plaintext must also exist in RAM so it can be displayed. The separate human viewer passphrase is stored only as a salted scrypt verifier (N=32768, r=8, p=3); no raw passphrase is stored.
- The UI uses a relative deadline based on request start, subtracts a safety margin, hides stale responses, clears the value on tab hiding, page restoration and connection errors, and refreshes regularly. It does not store passwords in browser storage, URLs, cookies or service workers. Copying is explicit and leaves a clipboard copy.
- **Screen/network timing cannot be atomic.** A response already in flight can arrive after rotation; the UI discards responses it considers expired. A suspended/frozen browser, screenshot or clipboard can retain an obsolete value. The server still rejects that value. Requests admitted just before expiry, downloaded content, streaming responses and upgraded connections are not retroactively revoked.
- Responses use no-store headers, a restrictive CSP, frame protection and no referrer. This does not erase historical caches from earlier deployments or stop a compromised browser, extension, OS or authorized viewer from copying a secret.
- Access logs are disabled and Caddy runtime logs are discarded. Python does not log headers, passwords, exception details or request bodies. This deliberate reduction in diagnostics also avoids older Caddy error logs capturing request metadata. Never enable debug, log_credentials, request tracing or verbose curl with real credentials.
- Authentication work/concurrency is bounded. Global rate budgets can deny legitimate access under load; this is a small private prototype, not a public high-volume authentication service.
- Basic Authentication sends a reusable base64-encoded credential with requests. Rotation is **not MFA**, not a one-time password, and not protection against replay during the current window. Anyone who can keep accessing the display can keep obtaining new passwords. HTTPS or an SSH tunnel is mandatory across a network, and the display deserves stronger identity controls before public use.

## Compatibility

Requirements: Linux, Python **3.11+**, Python/OpenSSL scrypt, Caddy **2.6.2+**, and systemd **247+** for the optional LoadCredential-based service units. Dependencies are pinned in requirements.txt. Node is only needed for the JavaScript timing regression tests.

Caddy 2.6.2 was the previously recorded reference version; that historical observation does not establish what is installed now. Run the preflight on the actual host. It prints versions, verifies required modules and validates the isolated configuration without contacting an admin API.

Caddy renamed basicauth to basic_auth in 2.8.0. This implementation uses forward_auth, available in 2.6.2, and does not depend on that rename. The CI matrix targets Caddy 2.6.2 and 2.11.9 with Python 3.11 and 3.14. An older version passing a syntax test does not establish current security maintenance. Prefer a vendor-maintained build and check advisories before network exposure.

The test matrix configuration is not itself proof of a successful run: check the branch's **Caddy rotation prototype** GitHub Actions result for the exact commit. A real target-server version, boot and systemd sandbox still require verification on that host.

## Quick local trial (no root; no changes to existing services)

Use an already installed Caddy binary. If it is missing, install/download a supported official binary deliberately; this project does not run a package installer that could start an existing caddy.service.

From this directory:

    python3 -m venv .venv
    .venv/bin/python -m pip install -r requirements.txt
    .venv/bin/python preflight.py
    mkdir -m 700 .local
    .venv/bin/python rotator.py setup-viewer --output .local/viewer.json

Choose a unique passphrase of 20-128 printable ASCII characters when prompted. Input is hidden; never put it in a command-line argument or environment variable.

Create a local config with the private socket path. This only writes .local/Caddyfile:

    .venv/bin/python - <<'PY'
    from pathlib import Path
    root = Path(".local").resolve()
    source = Path("config/Caddyfile.local").read_text()
    source = source.replace("/run/rotating-password/auth.sock", str(root / "auth.sock"))
    (root / "Caddyfile").write_text(source)
    PY

Terminal 1, from this directory:

    .venv/bin/python rotator.py serve \
      --socket "$PWD/.local/auth.sock" \
      --viewer-hash "$PWD/.local/viewer.json"

Terminal 2, from this directory:

    XDG_CONFIG_HOME="$PWD/.local/caddy-config" \
    XDG_DATA_HOME="$PWD/.local/caddy-data" \
      caddy run --config "$PWD/.local/Caddyfile" --adapter caddyfile

Open **http://127.0.0.1:9181** and sign in as viewer. Copy its password, open **http://127.0.0.1:9180**, and sign in as guest. Browser Basic Auth handling varies; after expiry it may prompt again or continue retrying a cached credential. A private browser window can make testing less confusing.

If the server is remote, first create a tunnel from your own computer, replacing user@server:

    ssh -N \
      -L 127.0.0.1:9180:127.0.0.1:9180 \
      -L 127.0.0.1:9181:127.0.0.1:9181 \
      user@server

Then open the same loopback URLs on your own computer. Keep both forwards bound to 127.0.0.1. If a port is already occupied, choose two unused high ports and update the isolated config and tunnel together. Never use caddy reload or caddy stop for this trial: they can target another instance's admin endpoint. Stop these two foreground processes with Ctrl-C.

## Automated verification

    .venv/bin/python -m unittest discover -s tests -v
    node tests/test_ui.cjs

The Python suite covers generation policy, exact boundaries, skipped windows, clock rollback, restarts, concurrent snapshots, RNG failure, viewer hashing/permissions, malformed/duplicate headers, cross-site requests, no-store policy and rate limits.

The integration tests launch actual Caddy and Python child processes on temporary ports/sockets. They verify HTTP and trusted test-certificate HTTPS, expiry, separate viewer/guest credentials, blocked internal routes, stripped downstream credentials, single-instance locking, fail-closed outages, recovery and absence of test credentials in process output. The tests terminate only their own child PIDs. OpenSSL generates throwaway certificates. No production services/configuration are used.

If Caddy is absent, integration tests explicitly skip; the unit tests can still run. A skipped run is **not full validation**. Set CADDY_BIN to an installed binary or put caddy on PATH. CI downloads official release binaries, verifies their published SHA-512 checksum files, runs preflight, and executes the integration tests. JavaScript tests simulate delayed responses, expiry, visibility, offline state and browser page restoration; they are not a visual/browser-engine test.

For a faster manual trial only, serve accepts --interval 10. systemd defaults remain 300 seconds.

## Optional isolated systemd installation

These are explicit installation steps, not actions the prototype runs itself. Review the new paths first and stop if those names already belong to another application. Check the Caddy binary path with command -v caddy; adjust the proxy unit if it is not /usr/bin/caddy. Check systemd --version is at least 247. Keep your existing /etc/caddy/Caddyfile and caddy.service separate.

Create two dedicated system users and one socket-access group if they do not already exist:

    sudo groupadd --system rotating-auth
    sudo useradd --system --gid rotating-auth --no-create-home --shell /usr/sbin/nologin rotating-auth
    sudo useradd --system --gid rotating-auth --no-create-home --shell /usr/sbin/nologin rotating-proxy

Install this directory's code (commands run from caddy-rotation):

    sudo install -d -o root -g root -m 0755 /opt/caddy-rotation /opt/caddy-rotation/static
    sudo install -o root -g root -m 0644 rotator.py preflight.py requirements.txt /opt/caddy-rotation/
    sudo install -o root -g root -m 0644 static/index.html static/app.js static/style.css /opt/caddy-rotation/static/
    sudo python3 -m venv /opt/caddy-rotation/.venv
    sudo /opt/caddy-rotation/.venv/bin/python -m pip install -r /opt/caddy-rotation/requirements.txt
    sudo install -d -o root -g root -m 0755 /etc/rotating-password
    sudo /opt/caddy-rotation/.venv/bin/python /opt/caddy-rotation/rotator.py setup-viewer \
      --output /etc/rotating-password/viewer.json
    sudo install -o root -g root -m 0644 config/Caddyfile.local /etc/rotating-password/Caddyfile
    sudo install -o root -g root -m 0644 systemd/rotating-password-auth.service systemd/rotating-password-proxy.service /etc/systemd/system/
    sudo /opt/caddy-rotation/.venv/bin/python /opt/caddy-rotation/preflight.py \
      --caddy /usr/bin/caddy --config /etc/rotating-password/Caddyfile
    sudo systemd-analyze verify /etc/systemd/system/rotating-password-auth.service /etc/systemd/system/rotating-password-proxy.service
    sudo systemctl daemon-reload
    sudo systemctl enable --now rotating-password-auth.service rotating-password-proxy.service

The verifier is root-owned mode 0600; systemd delivers a private credential copy only to the auth service. The auth runtime directory is mode 0750 and socket 0660. The separate Caddy user can connect to the socket, but cannot modify the Python code, verifier or configuration. The application has no network socket capability, no administrative capability and a read-only system filesystem. No sudoers rule is installed.

The Caddy admin API is disabled. To preserve 2.6.2 compatibility, the examples omit the newer persist_config Caddyfile option. Caddy may autosave its credential-free configuration into this instance's private XDG directory (volatile under /run in the systemd deployment); it never receives a configured password/verifier. Do not use --resume or reuse another Caddy instance's XDG directories. Its unit permits loopback IP traffic only; Python uses a private network namespace and AF_UNIX only. These sandbox settings rely on host kernel/systemd features and must be checked on the actual machine.

Verify after installation:

    systemctl is-active rotating-password-auth.service rotating-password-proxy.service
    sudo systemd-analyze security rotating-password-auth.service rotating-password-proxy.service
    sudo stat -c '%a %U %G %n' /run/rotating-password /run/rotating-password/auth.sock /etc/rotating-password/viewer.json
    ss -ltn
    curl --silent --output /dev/null --write-out '%{http_code}\n' http://127.0.0.1:9180/
    curl --silent --output /dev/null --write-out '%{http_code}\n' http://127.0.0.1:9181/api/current

Expect both curl calls to return 401. Check listeners are on loopback only, the socket is 660, and the credential file is 600. Do not add passwords to curl command lines. Perform an interactive sign-in, wait for a rotation, and verify an old credential no longer works. Test stop/restart and a host reboot before relying on unattended operation.

For an existing application, replace the protected site's final respond handler with a reverse_proxy to a **non-public** backend. Keep the ordered route, forward_auth and credential-stripping headers before it, and ensure every protected route goes through this gate. An independently accessible backend bypasses Caddy entirely. Do this as a separate reviewed deployment change.

## TLS example

config/Caddyfile.https.example supplies the same routes on separate TLS hostnames and high ports (9443/9444). It intentionally retains loopback binding and placeholder certificate paths. Supply real hostnames and an appropriate certificate/key, validate with preflight --config, and use matching client DNS/trust. Do not use -k or disable certificate verification with actual credentials.

The test suite validates the TLS mechanism using an ephemeral, explicitly trusted test certificate. It does not validate your future DNS, certificate renewal or hostname configuration. Changing to a tailnet/LAN IP also requires deliberately updating the bind address and the proxy unit's IPAddressAllow policy. A public deployment needs an additional review, especially for protecting the viewer display with strong identity/MFA.

## Recovery and maintenance

1. **Stop only the prototype:** sudo systemctl stop rotating-password-proxy.service rotating-password-auth.service. Existing caddy.service is unaffected.
2. **Lost synchronization or suspected guest disclosure:** sudo systemctl restart rotating-password-auth.service. A new password is created; reload the viewer page. Caddy requires no reload. HTTP auth checks during the restart fail closed.
3. **Viewer passphrase lost/compromised:** stop both prototype services. Generate /etc/rotating-password/viewer.json.new with setup-viewer, then replace the old file with sudo mv. Keep it root-owned 0600. Start both services again. Close old browser sessions. Restart discards the loaded old verifier and all guest credentials.
4. **502/503 or blank display:** check systemctl status for these two units, socket ownership/modes, the private verifier's presence, and preflight. Caddy runtime logs are intentionally discarded; use isolated configuration validation and dummy credentials for deeper debugging. Do not enable raw request logging to troubleshoot real credentials.
5. **Stale socket after a crash:** the gateway automatically replaces a socket only after acquiring its instance lock. Do not unlink an active lock or socket. If lock acquisition fails, identify the existing prototype process; do not start another worker.
6. **Bad code/config change:** stop the two prototype services, restore the prior reviewed code/config and matching pinned dependencies, validate, and start them again. Old rotating passwords will not return. Avoid backing up runtime sockets or plaintext passwords.
7. **Undo installation:** sudo systemctl disable --now rotating-password-proxy.service rotating-password-auth.service; then remove only these two unit files and run sudo systemctl daemon-reload. Retain code/config/verifier until you deliberately choose to delete them. Do not purge Caddy, remove shared packages, or touch existing sites.

A leaked viewer verifier permits offline guessing; replace the viewer passphrase with a strong unique one and investigate file access. Compromise of the gateway process, its OS user, the proxy process or the host administrator is outside this design's protection: the current password is necessarily in RAM, and the proxy is a trusted enforcement component.

Pin changes deliberately and rerun the matrix before upgrading dependencies or Caddy. Recheck vendor security updates independently of the compatibility floor.

## Primary references

- [Caddy forward_auth](https://caddyserver.com/docs/caddyfile/directives/forward_auth)
- [Caddy 2.6.2 forward_auth implementation](https://github.com/caddyserver/caddy/blob/v2.6.2/modules/caddyhttp/reverseproxy/forwardauth/caddyfile.go)
- [Caddy Basic Authentication and the directive rename](https://caddyserver.com/docs/caddyfile/directives/basic_auth)
- [Caddy global options](https://caddyserver.com/docs/caddyfile/options)
- [Caddy reverse proxy](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy)
- [systemd execution and credentials](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)
- [Python secrets](https://docs.python.org/3/library/secrets.html)
- [Uvicorn configuration](https://github.com/Kludex/uvicorn/blob/0.55.0/uvicorn/config.py)
