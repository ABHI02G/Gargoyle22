from pathlib import Path
import tempfile
import unittest

from ssh_brute_force_detector.config import Config, ConfigError, DEFAULT_CONFIG, load_config


class ConfigTests(unittest.TestCase):
    def load(self, text):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.toml"
            path.write_text(text, encoding="utf-8")
            return load_config(path)

    def test_default_config_is_loadable(self):
        config = self.load(DEFAULT_CONFIG)
        self.assertEqual(config.threshold, 5)
        self.assertEqual(config.source, "file")
        self.assertFalse(config.from_start)
        self.assertTrue(Path(config.database).is_absolute())

    def test_paths_resolve_against_config_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.toml"
            path.write_text('[monitor]\npath="logs/auth.log"\ndatabase="state/events.sqlite3"\n', encoding="utf-8")
            config = load_config(path)
            self.assertEqual(config.path, str(Path(directory) / "logs/auth.log"))
            self.assertEqual(config.database, str(Path(directory) / "state/events.sqlite3"))

    def test_unknown_sections_and_settings_fail(self):
        for text in ('[detction]\nthreshold=5\n', '[detection]\nthreshhold=5\n', 'monitor="file"\n', '[firewall]\nenforce=true\n'):
            with self.subTest(text=text), self.assertRaises(ConfigError):
                self.load(text)

    def test_malformed_and_missing_file_fail_cleanly(self):
        with self.assertRaises(ConfigError):
            self.load('[monitor\n')
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ConfigError):
                load_config(Path(directory) / "missing.toml")

    def test_types_and_numeric_bounds_are_strict(self):
        cases = [
            {"threshold": True}, {"threshold": 0}, {"threshold": 1.5},
            {"window_seconds": 0}, {"window_seconds": 86401},
            {"ban_seconds": 0}, {"ban_seconds": 86401},
            {"poll_seconds": True}, {"poll_seconds": float("nan")},
            {"poll_seconds": float("inf")}, {"poll_seconds": 0.01},
            {"retention_days": 0}, {"max_events": 9}, {"max_bans": 0},
            {"max_future_skew_seconds": -1}, {"max_future_skew_seconds": 301},
            {"from_start": 1}, {"threshold": 11, "max_events": 10},
        ]
        for changes in cases:
            with self.subTest(changes=changes), self.assertRaises(ConfigError):
                Config(**changes)

    def test_invalid_source_types_raise_config_error(self):
        for source in ([], {}, None, 1, "unknown"):
            with self.subTest(source=source), self.assertRaises(ConfigError):
                Config(source=source)

    def test_invalid_strings_and_service_names(self):
        cases = [{"path": ""}, {"database": 3}, {"timezone": "NoSuch/Zone"},
                 {"journal_unit": "ssh*"}, {"journal_unit": "ssh.service;id"},
                 {"journal_unit": "../ssh.service"}, {"helper_path": "bin/helper"}]
        for changes in cases:
            with self.subTest(changes=changes), self.assertRaises(ConfigError):
                Config(**changes)

    def test_invalid_allowlist_is_rejected(self):
        for allowlist in ("192.0.2.1", [3], ["example.com"], ["192.0.2.1/99"]):
            with self.subTest(allowlist=allowlist), self.assertRaises(ConfigError):
                Config(allowlist=allowlist)

    def test_allowlist_supports_address_network_and_both_families(self):
        config = Config(allowlist=["192.0.2.10", "198.51.100.10/24", "2001:db8::/32"])
        for ip in ("192.0.2.10", "198.51.100.255", "2001:db8::99", "127.0.0.99", "::1"):
            with self.subTest(ip=ip):
                self.assertTrue(config.allows(ip))
        for ip in ("192.0.2.11", "198.51.101.1", "2001:db9::1"):
            with self.subTest(ip=ip):
                self.assertFalse(config.allows(ip))
        self.assertIsInstance(config.allowlist, tuple)

    def test_loopback_is_exempt_even_with_empty_configured_allowlist(self):
        config = Config(allowlist=())
        self.assertTrue(config.allows("127.0.0.1"))
        self.assertTrue(config.allows("::1"))
        self.assertFalse(config.allows("192.0.2.1"))


if __name__ == "__main__":
    unittest.main()
