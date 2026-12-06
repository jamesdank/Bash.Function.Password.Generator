import unittest
from preflight import parse_caddy_version


class VersionTests(unittest.TestCase):
    def test_release_versions(self):
        self.assertEqual(parse_caddy_version("v2.6.2 h1:example"), (2, 6, 2))
        self.assertEqual(parse_caddy_version("v2.11.9"), (2, 11, 9))
        self.assertEqual(parse_caddy_version("2.8.0"), (2, 8, 0))

    def test_ambiguous_and_preview_versions_rejected(self):
        for value in ("(devel)", "v2.8.0-beta.1", "random 2.6.2", "v2.6", ""):
            with self.assertRaises(ValueError):
                parse_caddy_version(value)
