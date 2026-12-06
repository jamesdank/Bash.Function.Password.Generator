import asyncio
import base64
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import secrets
import tempfile
import unittest
from unittest.mock import patch

from rotator import App, Bucket, GROUPS, Rotation, ViewerAuth, generate_password, new_viewer_record, parse_basic, read_viewer_file


def auth(user, password):
    return (b"authorization", b"Basic " + base64.b64encode(user.encode() + b":" + password.encode()))


class Clock:
    def __init__(self):
        self.now = 1000.0
    def __call__(self):
        return self.now


class CoreTests(unittest.TestCase):
    def test_generation_policy(self):
        values = {generate_password() for _ in range(1000)}
        self.assertEqual(len(values), 1000)
        for value in values:
            self.assertEqual(len(value), 40)
            self.assertTrue(all(any(c in group for c in value) for group in GROUPS))

    def test_exact_boundary_no_grace_and_missed_periods(self):
        clock = Clock()
        state = Rotation(clock=clock)
        old = state.current()
        clock.now = 1299.999
        self.assertTrue(state.verify(b"guest", old["password"].encode()))
        clock.now = 1300
        self.assertFalse(state.verify(b"guest", old["password"].encode()))
        new = state.current()
        self.assertTrue(state.verify(b"guest", new["password"].encode()))
        self.assertEqual(new["expires_in_ms"], 300000)
        clock.now = 10000  # many periods missed, including suspend
        self.assertFalse(state.verify(b"guest", new["password"].encode()))
        self.assertEqual(state.current()["expires_in_ms"], 300000)

    def test_restart_revokes_and_user_is_exact(self):
        first, second = Rotation(), Rotation()
        password = first.current()["password"].encode()
        self.assertFalse(second.verify(b"guest", password))
        self.assertFalse(first.verify(b"Guest", password))
        self.assertFalse(first.verify(b"viewer", password))

    def test_concurrent_snapshot_is_single_generation(self):
        clock = Clock()
        state = Rotation(clock=clock)
        clock.now += 300
        with ThreadPoolExecutor(max_workers=16) as pool:
            snapshots = list(pool.map(lambda _: state.current(), range(100)))
        self.assertEqual(len({s["generation"] for s in snapshots}), 1)
        self.assertEqual(len({s["password"] for s in snapshots}), 1)
        self.assertTrue(all(state.verify(b"guest", s["password"].encode()) for s in snapshots))

    def test_rng_failure_fails_closed(self):
        clock = Clock()
        state = Rotation(clock=clock)
        old = state.current()["password"].encode()
        clock.now += 300
        def failed():
            raise OSError("test entropy failure")
        state.generator = failed
        with self.assertRaises(OSError):
            state.verify(b"guest", old)
        with self.assertRaises(OSError):
            state.current()
        state.generator = generate_password
        self.assertFalse(state.verify(b"guest", old))

    def test_clock_rollback_fails_closed(self):
        clock = Clock()
        state = Rotation(clock=clock)
        clock.now -= 1
        with self.assertRaises(RuntimeError):
            state.current()

    def test_invalid_intervals(self):
        for value in (0, -1, float("nan"), float("inf"), 86401):
            with self.assertRaises(ValueError):
                Rotation(value)

    def test_strict_basic_parsing(self):
        good = auth("guest", "colon:in-password")
        self.assertTrue(parse_basic([good]) == (b"guest", b"colon:in-password"))
        for headers in ([], [good, good], [(b"authorization", b"Basic !!!")],
                        [(b"authorization", b"Bearer abc")],
                        [(b"authorization", b"Basic " + base64.b64encode(b"no colon"))],
                        [auth("guest", "bad\npassword")],
                        [(b"authorization", b"Basic " + b"A" * 1100)]):
            self.assertIsNone(parse_basic(headers))

    def test_bucket_refill(self):
        clock = Clock()
        bucket = Bucket(2, 1, clock)
        self.assertTrue(bucket.take())
        self.assertTrue(bucket.take())
        self.assertFalse(bucket.take())
        clock.now += 1
        self.assertTrue(bucket.take())
        self.assertFalse(bucket.take())


class ViewerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.password = secrets.token_urlsafe(24)
        cls.record = new_viewer_record(cls.password)

    def test_viewer_hash_and_separation(self):
        verifier = ViewerAuth(self.record)
        self.assertTrue(verifier.verify(b"viewer", self.password.encode()))
        self.assertFalse(verifier.verify(b"guest", self.password.encode()))
        self.assertFalse(verifier.verify(b"viewer", b"incorrect"))
        self.assertNotIn(self.password, json.dumps(self.record))

    def test_weak_password_rejected(self):
        for password in ("short", "a" * 129, "a" * 25 + "\n", "\u00e9" * 25):
            with self.assertRaises(ValueError):
                new_viewer_record(password)

    def test_file_permissions_and_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "viewer.json"
            path.write_text(json.dumps(self.record))
            path.chmod(0o600)
            self.assertIsInstance(read_viewer_file(path), ViewerAuth)
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                read_viewer_file(path)
            path.chmod(0o600)
            link = Path(directory) / "link"
            link.symlink_to(path)
            with self.assertRaises(OSError):
                read_viewer_file(link)


class AppTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.password = secrets.token_urlsafe(24)
        cls.verifier = ViewerAuth(new_viewer_record(cls.password))

    def setUp(self):
        self.clock = Clock()
        self.state = Rotation(clock=self.clock)
        self.app = App(self.state, self.verifier)

    async def request(self, path, headers=(), method="GET", query=b""):
        events = []
        async def send(event):
            events.append(event)
        await self.app({"type": "http", "path": path, "method": method,
                        "headers": headers, "query_string": query}, None, send)
        return events[0]["status"], dict(events[0]["headers"]), events[1]["body"]

    async def test_authentication_on_all_display_routes(self):
        for path in ("/", "/app.js", "/style.css", "/api/current"):
            status, headers, body = await self.request(path)
            self.assertEqual(status, 401)
            self.assertIn(b"no-store", headers[b"cache-control"])
            self.assertIn(b"password-display", headers[b"www-authenticate"])

    async def test_snapshot_verifies_and_owner_cannot_open_target(self):
        status, headers, body = await self.request("/api/current", [auth("viewer", self.password)])
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertTrue(self.state.verify(b"guest", data["password"].encode()))
        self.assertNotIn(b"access-control-allow-origin", headers)
        self.assertIn(b"frame-ancestors 'none'", headers[b"content-security-policy"])
        self.assertEqual((await self.request("/verify", [auth("viewer", self.password)]))[0], 401)
        self.assertEqual((await self.request("/api/current", [auth("guest", data["password"])]))[0], 401)

    async def test_expiry_failure_and_no_plaintext_on_errors(self):
        current = self.state.current()
        credentials = [auth("guest", current["password"])]
        self.assertEqual((await self.request("/verify", credentials))[0], 204)
        self.clock.now += 300
        self.assertEqual((await self.request("/verify", credentials))[0], 401)
        self.clock.now += 300
        with patch.object(self.state, "generator", side_effect=OSError("sensitive error")):
            status, headers, body = await self.request("/verify", credentials)
            self.assertEqual(status, 503)
            self.assertNotIn(current["password"].encode(), body)
            self.assertNotIn(b"sensitive error", body)
            self.assertIn(b"no-store", headers[b"cache-control"])

    async def test_methods_queries_cross_site_and_forged_identity(self):
        credential = [auth("viewer", self.password)]
        self.assertEqual((await self.request("/api/current", credential, "POST"))[0], 405)
        self.assertEqual((await self.request("/api/current", credential, query=b"password=test"))[0], 400)
        self.assertEqual((await self.request("/api/current", credential + [(b"sec-fetch-site", b"cross-site")]))[0], 403)
        self.assertEqual((await self.request("/verify", [(b"remote-user", b"guest")]))[0], 401)
        self.assertEqual((await self.request("/api/current", credential + credential))[0], 401)
        self.assertEqual((await self.request("/missing", credential))[0], 404)

    async def test_rate_limit_is_fail_closed(self):
        self.app.viewer_budget = Bucket(0, 0)
        status, headers, _ = await self.request("/api/current", [auth("viewer", self.password)])
        self.assertEqual(status, 429)
        self.assertEqual(headers[b"retry-after"], b"1")


if __name__ == "__main__":
    unittest.main()
