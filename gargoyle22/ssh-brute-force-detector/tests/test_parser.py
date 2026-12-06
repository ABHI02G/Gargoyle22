import json
import unittest
from datetime import datetime, timezone
from unittest.mock import patch
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ssh_brute_force_detector.parser import ParseError, parse_line


class ParserTests(unittest.TestCase):
    def line(self, message, prefix="2026-11-29T12:00:00+00:00 lab sshd[123]: "):
        return prefix + message

    def test_failed_password_extracts_fields(self):
        event = parse_line(self.line("Failed password for alice from 192.0.2.10 port 4242 ssh2"), "event-1")
        self.assertEqual((event.event_id, event.host, event.ip, event.username, event.result),
                         ("event-1", "lab", "192.0.2.10", "alice", "failure"))
        self.assertEqual(event.timestamp, datetime(2026, 11, 29, 12, tzinfo=timezone.utc).timestamp())

    def test_invalid_user_prefix(self):
        event = parse_line(self.line("Failed password for invalid user admin from 192.0.2.11 port 1234 ssh2"), "e")
        self.assertEqual(event.username, "admin")
        self.assertEqual(event.result, "failure")

    def test_ipv6_and_publickey_success(self):
        event = parse_line(self.line("Accepted publickey for root from 2001:0db8::1 port 333 ssh2: ED25519 SHA256:abc"), "e")
        self.assertEqual((event.ip, event.result), ("2001:db8::1", "success"))

    def test_mapped_ipv4_normalization(self):
        event = parse_line(self.line("Failed publickey for root from ::ffff:192.0.2.1 port 123 ssh2"), "e")
        self.assertEqual(event.ip, "192.0.2.1")

    def test_accepted_password(self):
        event = parse_line(self.line("Accepted password for alice from 192.0.2.10 port 4242 ssh2"), "e")
        self.assertEqual(event.result, "success")

    def test_bsd_year_rollover(self):
        event = parse_line(self.line("Failed password for root from 192.0.2.1 port 1 ssh2", "Dec 31 23:59:59 host sshd[2]: "),
                           "e", now=datetime(2027, 1, 1, 0, 1, tzinfo=timezone.utc))
        self.assertEqual(event.timestamp, datetime(2026, 12, 31, 23, 59, 59, tzinfo=timezone.utc).timestamp())

    def test_bsd_timezone(self):
        try:
            ZoneInfo("Asia/Kolkata")
        except ZoneInfoNotFoundError:
            self.skipTest("Optional IANA timezone database is not installed")
        event = parse_line(self.line("Failed password for root from 192.0.2.1 port 1 ssh2", "Nov 29 12:00:00 host sshd[2]: "),
                           "e", now=datetime(2026, 11, 29, tzinfo=timezone.utc), timezone="Asia/Kolkata")
        self.assertEqual(event.timestamp, datetime(2026, 11, 29, 6, 30, tzinfo=timezone.utc).timestamp())

    def test_default_utc_does_not_require_iana_timezone_database(self):
        with patch("ssh_brute_force_detector.parser.ZoneInfo", side_effect=ZoneInfoNotFoundError("missing")):
            event = parse_line(self.line("Failed password for root from 192.0.2.1 port 1 ssh2"), "e")
        self.assertEqual(event.ip, "192.0.2.1")

    def test_modern_daemons_and_timezone_offsets(self):
        for name in ("sshd-session", "sshd-auth"):
            event = parse_line(self.line("Failed password for bob from 192.0.2.2 port 45 ssh2",
                                        f"2026-11-29T17:30:00.123456789+05:30 lab {name}[22]: "), "e")
            self.assertAlmostEqual(event.timestamp, datetime(2026, 11, 29, 12, 0, 0, 123456, tzinfo=timezone.utc).timestamp(), places=5)

    def test_ignores_double_counting_and_nonssh(self):
        for message in ("Invalid user admin from 192.0.2.1 port 12",
                        "pam_unix(sshd:auth): authentication failure; rhost=192.0.2.1 user=root",
                        "Connection closed by authenticating user root 192.0.2.1 port 12 [preauth]"):
            self.assertIsNone(parse_line(self.line(message), "e"))
        self.assertIsNone(parse_line("2026-11-29T12:00:00Z lab cron[1]: Failed password for root from 192.0.2.1 port 12 ssh2", "e"))

    def test_rejects_ambiguous_username_and_invalid_ip(self):
        for message in ("Failed password for invalid user x from 198.51.100.1 port 12 ssh2 from 192.0.2.2 port 22 ssh2",
                        "Failed password for root from attacker.example port 2 ssh2",
                        "Failed password for root from 192.0.2.999 port 2 ssh2",
                        "Failed password for root from fe80::1%eth0 port 2 ssh2",
                        "Failed password for root from 192.0.2.1 port 0 ssh2",
                        "Failed password for root from 192.0.2.1 port 65536 ssh2",
                        "Failed password for root from 192.0.2.1 port 12 ssh2: injected",
                        "Accepted password for invalid user root from 192.0.2.1 port 12 ssh2"):
            with self.subTest(message=message), self.assertRaises(ParseError):
                parse_line(self.line(message), "e")

    def test_malformed_timestamp(self):
        for timestamp in ("2026-13-29T12:00:00Z", "2026-11-29T12:00:00", "2026-11-29T12:00:00+01:99", "Feb 30 12:00:00"):
            with self.subTest(timestamp=timestamp), self.assertRaises(ParseError):
                parse_line(self.line("Failed password for root from 192.0.2.1 port 2 ssh2", timestamp + " lab sshd[2]: "), "e")

    def journal(self, **changes):
        record = {"MESSAGE": "Failed password for root from 192.0.2.10 port 2222 ssh2",
                  "_COMM": "sshd", "_SYSTEMD_UNIT": "ssh.service", "_HOSTNAME": "host",
                  "__REALTIME_TIMESTAMP": "1795953600000000"}
        record.update(changes)
        return json.dumps(record)

    def test_journal_trusted_metadata(self):
        event = parse_line(self.journal(), "cursor-1")
        self.assertEqual((event.host, event.ip, event.timestamp), ("host", "192.0.2.10", 1795953600.0))
        record = {"MESSAGE": "Accepted publickey for root from 2001:db8::1 port 12 ssh2: ED25519 SHA256:xyz",
                  "_EXE": "/usr/lib/openssh/sshd-session", "__REALTIME_TIMESTAMP": "1795953600000000"}
        self.assertEqual(parse_line(json.dumps(record), "c").result, "success")

    def test_journal_rejects_untrusted_identifier(self):
        record = {"MESSAGE": "Failed password for root from 192.0.2.1 port 12 ssh2",
                  "SYSLOG_IDENTIFIER": "sshd", "__REALTIME_TIMESTAMP": "1795953600000000"}
        self.assertIsNone(parse_line(json.dumps(record), "e"))
        self.assertIsNone(parse_line(self.journal(_COMM="logger"), "e"))
        self.assertIsNone(parse_line(self.journal(_SYSTEMD_UNIT="user@1000.service"), "e"))
        self.assertIsNone(parse_line(self.journal(_EXE="/tmp/sshd"), "e"))

    def test_malformed_journal(self):
        for record in (self.journal(MESSAGE=[70, 97]), self.journal(__REALTIME_TIMESTAMP="NaN"),
                       self.journal(__REALTIME_TIMESTAMP=True), self.journal(__REALTIME_TIMESTAMP="99999999999999999999"),
                       self.journal(_HOSTNAME="bad\nhost"), '{"_COMM":"sshd","_COMM":"logger"}', '{oops'):
            with self.subTest(record=record), self.assertRaises(ParseError):
                parse_line(record, "e")

    def test_empty_control_and_large_records(self):
        self.assertIsNone(parse_line("\n", "e"))
        with self.assertRaises(ParseError):
            parse_line("x" * 65537, "e")
        with self.assertRaises(ParseError):
            parse_line(self.line("Failed password for root from 192.0.2.1 port 12 ssh2\nInjected"), "e")


if __name__ == "__main__":
    unittest.main()
