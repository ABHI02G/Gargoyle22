"""Firewall tests use fake subprocesses; they never touch the host firewall."""

from __future__ import annotations

import copy
import io
import ipaddress
import json
from pathlib import Path
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from ssh_brute_force_detector.firewall import FirewallError, NftFirewall, canonical_ip
from ssh_brute_force_detector import firewall_helper as helper


def policy():
    return helper.Policy((22,), (*helper.LOOPBACK, ipaddress.ip_network("192.0.2.9/32")), 3600)


def document(bans=None, configured=None):
    configured = configured or policy()
    objects = []
    for command in helper._setup_commands(configured):
        objects.append(copy.deepcopy(next(iter(command.values()))))
    for item in objects:
        if "set" not in item:
            continue
        version = 4 if item["set"]["name"] == "blocked_v4" else 6
        item["set"]["elem"] = [
            {"elem": {"val": address, "timeout": 600, "expires": seconds}}
            for address, seconds in (bans or {}).items()
            if ipaddress.ip_address(address).version == version
        ]
    return {"nftables": [{"metainfo": {"json_schema_version": 1}}, *objects]}


class ClientTests(unittest.TestCase):
    @patch("ssh_brute_force_detector.firewall.subprocess.run")
    def test_ban_uses_sudo_no_arguments_and_json_stdin(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, '{"ok":true}', "")
        NftFirewall().ban("2001:0db8::1", 600)
        args, options = run.call_args
        self.assertEqual(args[0], ["/usr/bin/sudo", "-n", "--",
                                 "/opt/ssh-brute-force-detector/.venv/bin/ssh-guard-firewall"])
        self.assertEqual(json.loads(options["input"]),
                         {"operation": "ban", "ip": "2001:db8::1", "seconds": 600})
        self.assertNotIn("shell", options)
        self.assertEqual(options["cwd"], "/")

    @patch("ssh_brute_force_detector.firewall.subprocess.run")
    def test_rejects_injection_before_subprocess(self, run):
        for ip in ("192.0.2.1; reboot", "$(whoami)", "example.com", "fe80::1%eth0", "1.2.3.4\n"):
            with self.subTest(ip=ip), self.assertRaises(FirewallError):
                NftFirewall().ban(ip, 30)
        run.assert_not_called()

    def test_ipv4_mapped_normalization(self):
        self.assertEqual(canonical_ip("::ffff:192.0.2.4"), "192.0.2.4")

    @patch("ssh_brute_force_detector.firewall.subprocess.run")
    def test_invalid_durations(self, run):
        for value in (0, -1, True, 2.5, "600", 86401):
            with self.subTest(value=value), self.assertRaises(FirewallError):
                NftFirewall().ban("192.0.2.1", value)
        run.assert_not_called()

    @patch("ssh_brute_force_detector.firewall.subprocess.run")
    def test_failed_helper_is_not_success(self, run):
        run.return_value = subprocess.CompletedProcess([], 1, "", "not allowed")
        with self.assertRaisesRegex(FirewallError, "not allowed"):
            NftFirewall().ban("192.0.2.1", 30)

    @patch("ssh_brute_force_detector.firewall.subprocess.run")
    def test_timeout(self, run):
        run.side_effect = subprocess.TimeoutExpired("sudo", 20)
        with self.assertRaises(FirewallError):
            NftFirewall().check()

    @patch("ssh_brute_force_detector.firewall.subprocess.run")
    def test_helper_response_validation(self, run):
        for reply in ("not json", "[]", '{"ok":false}', '{}'):
            run.return_value = subprocess.CompletedProcess([], 0, reply, "")
            with self.subTest(reply=reply), self.assertRaises(FirewallError):
                NftFirewall().check()

    @patch("ssh_brute_force_detector.firewall.subprocess.run")
    def test_list(self, run):
        run.return_value = subprocess.CompletedProcess(
            [], 0, '{"ok":true,"bans":{"192.0.2.1":599,"2001:db8::1":42}}', "")
        self.assertEqual(NftFirewall().list_bans(), {"192.0.2.1": 599, "2001:db8::1": 42})

    @patch("ssh_brute_force_detector.firewall.subprocess.run")
    def test_bad_list_is_rejected(self, run):
        for bans in ([], {"192.0.2.1": True}, {"192.0.2.1": 86401}, {"2001:0db8::1": 30}):
            run.return_value = subprocess.CompletedProcess([], 0, json.dumps({"ok": True, "bans": bans}), "")
            with self.subTest(bans=bans), self.assertRaises(FirewallError):
                NftFirewall().list_bans()

    @patch("ssh_brute_force_detector.firewall.subprocess.run")
    def test_preflight_requires_management_policy(self, run):
        run.return_value = subprocess.CompletedProcess(
            [], 0, '{"ok":true,"management_allowlist_configured":false}', "")
        with self.assertRaisesRegex(FirewallError, "management"):
            NftFirewall().check()
        run.return_value.stdout = '{"ok":true,"management_allowlist_configured":true}'
        NftFirewall().check()


class RequestTests(unittest.TestCase):
    def test_valid_ban(self):
        request = helper.read_request(io.BytesIO(b'{"operation":"ban","ip":"2001:0db8::1","seconds":30}'))
        self.assertEqual(request["ip"], "2001:db8::1")

    def test_size_limit(self):
        with self.assertRaisesRegex(FirewallError, "4096"):
            helper.read_request(io.BytesIO(b" " * 4097))

    def test_rejects_extra_fields_commands_and_bad_values(self):
        requests = [
            {"operation": "ban", "ip": "192.0.2.1", "seconds": 1, "table": "filter"},
            {"operation": "flush"}, {"operation": "list", "config": "/tmp/evil"},
            {"operation": "ban", "ip": "192.0.2.1", "seconds": True},
            {"operation": "ban", "ip": "192.0.2.1", "seconds": 86401},
            {"operation": "ban", "ip": "192.0.2.1; flush ruleset", "seconds": 30},
            {"operation": []}, [], None,
        ]
        for request in requests:
            with self.subTest(request=request), self.assertRaises(FirewallError):
                helper.read_request(io.StringIO(json.dumps(request)))


class PolicyTests(unittest.TestCase):
    def test_root_policy_protects_management_and_special_addresses(self):
        configured = policy()
        for address in ("192.0.2.9", "127.0.0.1", "::1", "0.0.0.0", "224.0.0.1", "fe80::1"):
            self.assertFalse(configured.permits_ban(address), address)
        self.assertTrue(configured.permits_ban("192.0.2.10"))

    def test_management_allowlist_required(self):
        configured = helper.Policy((22,), helper.LOOPBACK, 3600)
        with patch.object(helper, "_table") as table, self.assertRaisesRegex(FirewallError, "management"):
            helper.handle_request({"operation": "ban", "ip": "192.0.2.1", "seconds": 30}, configured)
        table.assert_not_called()

    def test_policy_enforced_independently(self):
        with patch.object(helper, "_table") as table:
            with self.assertRaisesRegex(FirewallError, "protected"):
                helper.handle_request({"operation": "ban", "ip": "192.0.2.9", "seconds": 30}, policy())
            with self.assertRaisesRegex(FirewallError, "duration"):
                helper.handle_request({"operation": "ban", "ip": "192.0.2.1", "seconds": 3601}, policy())
        table.assert_not_called()

    def test_file_ownership_mode_and_type(self):
        bad = [(0, stat.S_IFREG | 0o666), (1000, stat.S_IFREG | 0o600),
               (0, stat.S_IFLNK | 0o777), (0, stat.S_IFDIR | 0o700)]
        for uid, mode in bad:
            with self.subTest(uid=uid, mode=mode), self.assertRaises(FirewallError):
                helper._secure_stat(SimpleNamespace(st_uid=uid, st_mode=mode), "policy")
        helper._secure_stat(SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o644), "policy")

    def test_policy_schema(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "firewall.toml"
            path.write_text('ports = [2222, 22]\nallowlist = ["192.0.2.9/32"]\nmax_ban_seconds = 600\n')
            with patch.object(helper, "_secure_parents"), patch.object(helper, "_secure_stat"):
                configured = helper.load_policy(path)
            self.assertEqual(configured.ports, (22, 2222))
            self.assertEqual(configured.max_ban_seconds, 600)
            self.assertTrue(configured.has_management_allowlist)

    def test_policy_rejects_bad_schema_and_network(self):
        base = 'ports = [22]\nallowlist = ["192.0.2.9/32"]\nmax_ban_seconds = 600\n'
        variations = [base + 'command="evil"\n', base.replace('[22]', '[true]'),
                      base.replace('[22]', '[22,22]'), base.replace('600', '86401'),
                      base.replace('192.0.2.9/32', '0.0.0.0/0'),
                      base.replace('192.0.2.9/32', '::ffff:192.0.2.9/128'),
                      base.replace('192.0.2.9/32', '192.0.2.9/24')]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "firewall.toml"
            for data in variations:
                path.write_text(data)
                with self.subTest(data=data), patch.object(helper, "_secure_parents"), \
                        patch.object(helper, "_secure_stat"), self.assertRaises(FirewallError):
                    helper.load_policy(path)


class NftSchemaTests(unittest.TestCase):
    def test_owned_table_is_accepted(self):
        helper.validate_table(document(), policy())

    def test_foreign_rules_and_changed_ports_rejected(self):
        foreign = document()
        foreign["nftables"][-1]["rule"]["comment"] = "someone else's rule"
        changed = document()
        changed["nftables"][-1]["rule"]["expr"][-1] = {"accept": None}
        extra = document()
        extra["nftables"].append({"chain": {"name": "foreign"}})
        for candidate in (foreign, changed, extra, document(configured=helper.Policy((2222,), policy().allowlist, 600))):
            with self.subTest(candidate=candidate), self.assertRaises(FirewallError):
                helper.validate_table(candidate, policy())

    def test_nft_known_normalized_expression_forms(self):
        candidate = document()
        rule = candidate["nftables"][-1]["rule"]
        rule["expr"][0]["match"]["op"] = "in"
        rule["expr"][1]["match"]["right"] = {"set": [22]}
        rule["expr"][2]["match"]["right"] = {"set": [8]}
        rule["expr"].insert(0, {"match": {"op": "==", "left": {"meta": {"key": "l4proto"}}, "right": 6}})
        helper.validate_table(candidate, policy())

    def test_broader_state_and_protocol_are_not_normalized_away(self):
        for value in (2, {"set": ["new", "established"]}, "established"):
            candidate = document()
            candidate["nftables"][-1]["rule"]["expr"][2]["match"]["right"] = value
            with self.subTest(value=value), self.assertRaises(FirewallError):
                helper.validate_table(candidate, policy())

    def test_expiry_is_seconds_not_kernel_milliseconds(self):
        self.assertEqual(helper.parse_bans(document({"192.0.2.1": 599, "2001:db8::1": 3.25})),
                         {"192.0.2.1": 599, "2001:db8::1": 4})
        command = helper._element("add", "192.0.2.1", 600)
        self.assertEqual(command["add"]["element"]["elem"][0]["elem"]["timeout"], 600)

    def test_non_expiring_elements_rejected(self):
        candidate = document()
        candidate["nftables"][2]["set"]["elem"] = ["192.0.2.1"]
        with self.assertRaises(FirewallError):
            helper.parse_bans(candidate)

    def test_bad_expiry_rejected(self):
        for expiry in (None, True, -1, 86401, float("inf"), float("nan")):
            with self.subTest(expiry=expiry), self.assertRaises(FirewallError):
                helper.parse_bans(document({"192.0.2.1": expiry}))

    def test_setup_scopes_rules_to_ssh_and_new_connections(self):
        commands = helper._setup_commands(policy())
        self.assertEqual(commands[0], {"create": {"table": {"family": "inet", "name": "ssh_guard"}}})
        self.assertNotIn('"flush"', json.dumps(commands))
        for version in (4, 6):
            rule = helper._rule(policy(), version)
            self.assertEqual(rule["expr"][1]["match"]["right"], 22)
            self.assertEqual(rule["expr"][2]["match"]["right"], "new")


class OperationTests(unittest.TestCase):
    @patch.object(helper, "_nft")
    @patch.object(helper, "_table")
    def test_first_ban_creates_and_verifies(self, table, nft):
        table.side_effect = [None, document({"192.0.2.1": 29})]
        reply = helper.handle_request({"operation": "ban", "ip": "192.0.2.1", "seconds": 30}, policy())
        self.assertTrue(reply["ok"])
        commands = json.loads(nft.call_args.args[1])["nftables"]
        self.assertEqual(len(commands), 7)
        self.assertEqual(commands[-1]["add"]["element"]["name"], "blocked_v4")

    @patch.object(helper, "_nft")
    @patch.object(helper, "_table", return_value=document({"192.0.2.1": 29}))
    def test_repeated_ban_does_not_duplicate_or_extend(self, table, nft):
        helper.handle_request({"operation": "ban", "ip": "192.0.2.1", "seconds": 60}, policy())
        nft.assert_not_called()

    @patch.object(helper, "_nft")
    @patch.object(helper, "_table")
    def test_successful_command_without_installed_ban_is_error(self, table, nft):
        table.side_effect = [None, document()]
        with self.assertRaisesRegex(FirewallError, "confirm"):
            helper.handle_request({"operation": "ban", "ip": "192.0.2.1", "seconds": 30}, policy())

    @patch.object(helper, "_nft")
    @patch.object(helper, "_table", return_value=None)
    def test_unban_missing_is_idempotent_and_does_not_create_table(self, table, nft):
        helper.handle_request({"operation": "unban", "ip": "192.0.2.1"}, policy())
        nft.assert_not_called()

    @patch.object(helper, "_nft")
    @patch.object(helper, "_table", return_value=document({"2001:db8::1": 29}))
    def test_unban_removes_only_one_own_element(self, table, nft):
        helper.handle_request({"operation": "unban", "ip": "2001:db8::1"}, policy())
        commands = json.loads(nft.call_args.args[1])["nftables"]
        self.assertEqual(commands, [{"delete": {"element": {
            "family": "inet", "table": "ssh_guard", "name": "blocked_v6", "elem": ["2001:db8::1"],
        }}}])

    @patch.object(helper, "_nft", side_effect=FirewallError("expired"))
    @patch.object(helper, "_table")
    def test_unban_handles_native_expiry_race(self, table, nft):
        table.side_effect = [document({"192.0.2.1": 0}), document()]
        self.assertTrue(helper.handle_request({"operation": "unban", "ip": "192.0.2.1"}, policy())["ok"])

    @patch.object(helper, "_nft", side_effect=FirewallError("permission denied"))
    @patch.object(helper, "_table", return_value=document({"192.0.2.1": 29}))
    def test_unban_failed_enforcement_remains_error(self, table, nft):
        with self.assertRaisesRegex(FirewallError, "permission"):
            helper.handle_request({"operation": "unban", "ip": "192.0.2.1"}, policy())

    @patch.object(helper, "_nft")
    @patch.object(helper, "_table", return_value=None)
    def test_check_is_read_only(self, table, nft):
        reply = helper.handle_request({"operation": "check"}, policy())
        self.assertFalse(reply["table_exists"])
        nft.assert_not_called()

    @patch.object(helper.subprocess, "run")
    def test_nft_failure_and_timeout_are_errors(self, run):
        run.return_value = subprocess.CompletedProcess([], 1, "", "operation not permitted")
        with self.assertRaisesRegex(FirewallError, "operation not permitted"):
            helper._nft(["list", "tables"])
        run.side_effect = subprocess.TimeoutExpired("nft", 5)
        with self.assertRaises(FirewallError):
            helper._nft(["list", "tables"])


if __name__ == "__main__":
    unittest.main()
