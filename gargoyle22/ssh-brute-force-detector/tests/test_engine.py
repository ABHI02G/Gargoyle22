import math
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ssh_brute_force_detector.config import Config
from ssh_brute_force_detector.engine import Engine
from ssh_brute_force_detector.models import Event
from ssh_brute_force_detector.storage import Store


class FakeFirewall:
    def __init__(self):
        self.entries = {}
        self.calls = []
        self.failures = 0

    def ban(self, ip, seconds):
        self.calls.append(("ban", ip, seconds))
        if self.failures:
            self.failures -= 1
            raise RuntimeError("synthetic firewall failure")
        self.entries[ip] = seconds

    def unban(self, ip):
        self.calls.append(("unban", ip))
        if self.failures:
            self.failures -= 1
            raise RuntimeError("synthetic firewall failure")
        self.entries.pop(ip, None)

    def list_bans(self):
        return dict(self.entries)


class EngineTests(unittest.TestCase):
    ip = "192.0.2.10"

    def setUp(self):
        self.store = Store(":memory:")
        self.addCleanup(self.store.close)
        self.config = Config(threshold=3, window_seconds=60, ban_seconds=120)
        self.notices = []
        self.engine = Engine(self.config, self.store, emit=self.notices.append)

    def event(self, number, when=1000, *, ip=None, result="failure"):
        return Event(str(number), when, "lab", ip or self.ip, "student", result)

    def trigger(self, engine=None, start=1000, ip=None):
        engine = engine or self.engine
        for number in range(3):
            engine.ingest(self.event(f"{ip}:{start}:{number}", start + number, ip=ip), now=start + number)

    def actions(self, operation=None):
        rows = self.store.conn.execute("SELECT * FROM actions ORDER BY id").fetchall()
        return [dict(row) for row in rows if operation is None or row["operation"] == operation]

    def live(self):
        firewall = FakeFirewall()
        engine = Engine(self.config, self.store, enforce=True, firewall=firewall, emit=self.notices.append)
        return engine, firewall

    def test_threshold_counts_unique_failures_and_emits_once(self):
        first = self.event(1)
        self.engine.ingest(first, now=1000)
        self.engine.ingest(first, now=1001)
        self.engine.ingest(self.event(2, 1002), now=1002)
        self.engine.ingest(self.event("success", 1003, result="success"), now=1003)
        self.assertEqual(self.actions("ban"), [])
        self.engine.ingest(self.event(3, 1004), now=1004)
        self.engine.ingest(self.event(4, 1005), now=1005)
        self.assertEqual(len(self.actions("ban")), 1)
        self.assertEqual(self.store.status()["counters"]["duplicate_events"], 1)
        self.engine.drain(1005)
        self.assertEqual(self.store.bans()[0]["state"], "active")
        self.assertEqual(self.actions("ban")[0]["status"], "done")
        self.assertEqual([n["status"] for n in self.notices if n["type"] == "action"], ["simulated"])

    def test_old_failures_expire_from_window(self):
        self.engine.ingest(self.event(1, 1000), now=1000)
        self.engine.ingest(self.event(2, 1001), now=1001)
        self.engine.ingest(self.event(3, 1062), now=1062)
        self.assertEqual(self.actions("ban"), [])
        self.engine.ingest(self.event(4, 1063), now=1063)
        self.engine.ingest(self.event(5, 1064), now=1064)
        self.assertEqual(len(self.actions("ban")), 1)

    def test_window_includes_exact_lower_boundary(self):
        self.engine.ingest(self.event(1, 1000), now=1000)
        self.engine.ingest(self.event(2, 1030), now=1030)
        self.engine.ingest(self.event(3, 1060), now=1060)
        self.assertEqual(len(self.actions("ban")), 1)

    def test_counts_are_separate_per_address(self):
        for index, ip in enumerate((self.ip, "192.0.2.11", "2001:db8::10")):
            self.engine.ingest(self.event(index, ip=ip), now=1000)
        self.assertEqual(self.actions("ban"), [])

    def test_allowlist_retains_events_without_enforcement(self):
        config = Config(threshold=3, allowlist=("192.0.2.0/24", "2001:db8::/32"))
        engine = Engine(config, self.store, emit=self.notices.append)
        for ip in (self.ip, "2001:db8::10", "127.0.0.9", "::1"):
            self.trigger(engine, ip=ip)
        self.assertEqual(self.actions("ban"), [])
        self.assertEqual(len(self.store.events(100)), 12)
        self.assertTrue(all(row["disposition"] == "allowlisted" for row in self.store.events(100)))

    def test_stale_and_far_future_records_are_audited_but_not_counted(self):
        for index, when in enumerate((900, 901, 902, 1031, 1032, 1033)):
            self.engine.ingest(self.event(index, when), now=1000)
        self.assertEqual(self.actions("ban"), [])
        dispositions = [row["disposition"] for row in self.store.events()]
        self.assertEqual(dispositions.count("stale"), 3)
        self.assertEqual(dispositions.count("future"), 3)

    def test_success_after_threshold_is_investigation_alert(self):
        self.trigger()
        self.engine.ingest(self.event("success", 1004, result="success"), now=1004)
        self.assertEqual(len(self.actions("suspicious_success")), 1)
        self.assertIn("not proof", self.actions("suspicious_success")[0]["detail"])
        self.assertEqual(len(self.actions("ban")), 1)

    def test_parse_error_advances_checkpoint_without_event(self):
        self.engine.ingest(None, now=1000, source="file:test", checkpoint={"offset": 44}, parse_error="invalid address")
        self.assertEqual(self.store.checkpoint("file:test"), {"offset": 44})
        self.assertEqual(self.store.events(), [])
        self.assertEqual(self.store.status()["counters"]["parse_errors"], 1)

    def test_invalid_event_rolls_back_checkpoint_and_counters(self):
        self.engine.ingest(self.event("valid"), now=1000, source="test", checkpoint={"offset": 10})
        before = self.store.status()["counters"]
        for index, event in enumerate((self.event("bad-ip", ip="not-an-ip"), self.event("nan", math.nan), self.event("bad-result", result="unknown"))):
            with self.subTest(index=index), self.assertRaises(ValueError):
                self.engine.ingest(event, now=1001, source="test", checkpoint={"offset": 20})
            self.assertEqual(self.store.checkpoint("test"), {"offset": 10})
            self.assertEqual(self.store.status()["counters"], before)
        self.assertEqual(len(self.store.events()), 1)

    def test_restart_keeps_window_dedup_and_checkpoint(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "state.sqlite3")
            store = Store(path)
            engine = Engine(self.config, store)
            engine.ingest(self.event(1), now=1000, source="test", checkpoint={"offset": 10})
            engine.ingest(self.event(2, 1001), now=1001, source="test", checkpoint={"offset": 20})
            store.close()
            store = Store(path)
            try:
                engine = Engine(self.config, store)
                self.assertEqual(store.checkpoint("test"), {"offset": 20})
                engine.ingest(self.event(2, 1001), now=1002, source="test", checkpoint={"offset": 20})
                engine.ingest(self.event(3, 1003), now=1003, source="test", checkpoint={"offset": 30})
                self.assertEqual(len(store.bans()), 1)
                self.assertEqual(store.bans()[0]["state"], "pending")
                self.assertEqual(store.checkpoint("test"), {"offset": 30})
                self.assertEqual(store.status()["counters"]["duplicate_events"], 1)
            finally:
                store.close()

    def test_failed_action_retries_with_remaining_expiry(self):
        engine, firewall = self.live()
        firewall.failures = 1
        self.trigger(engine)
        engine.drain(1002)
        self.assertEqual(self.actions("ban")[0]["status"], "failed")
        self.assertEqual(self.store.bans()[0]["state"], "pending")
        self.assertEqual(firewall.entries, {})
        engine.drain(1003)
        self.assertEqual(len(firewall.calls), 1)
        engine.drain(1004)
        self.assertEqual(firewall.entries[self.ip], 118)
        self.assertEqual(self.actions("ban")[0]["status"], "done")
        self.assertEqual(self.actions("ban")[0]["attempts"], 2)
        self.assertIsNone(self.store.bans()[0]["last_error"])

    def test_expired_pending_ban_is_never_sent(self):
        engine, firewall = self.live()
        self.trigger(engine)
        engine.drain(1122)
        self.assertEqual(firewall.calls, [])
        self.assertEqual(self.actions("ban")[0]["status"], "expired")
        self.assertEqual(self.store.bans()[0]["state"], "expired")

    def test_reconciliation_restores_missing_ban_and_removes_orphan(self):
        engine, firewall = self.live()
        self.trigger(engine)
        engine.drain(1002)
        firewall.entries.clear()
        firewall.entries["198.51.100.99"] = 100
        engine.reconcile(1005)
        self.assertEqual(firewall.entries, {self.ip: 117})
        self.assertEqual(self.store.bans()[0]["state"], "active")
        self.assertEqual(len(self.actions("ban")), 2)
        engine.reconcile(1006)
        self.assertEqual(len(self.actions("ban")), 2)

    def test_new_allowlist_cancels_pending_and_existing_bans(self):
        engine, firewall = self.live()
        self.trigger(engine)
        engine.drain(1002)
        config = Config(threshold=3, allowlist=(self.ip,))
        updated = Engine(config, self.store, enforce=True, firewall=firewall)
        updated.reconcile(1003)
        self.assertEqual(firewall.entries, {})
        self.assertEqual(self.store.bans()[0]["state"], "released")

    def test_new_allowlist_cancels_failed_ban_before_retry(self):
        engine, firewall = self.live()
        firewall.failures = 1
        self.trigger(engine)
        engine.drain(1002)
        updated = Engine(Config(allowlist=(self.ip,)), self.store, enforce=True, firewall=firewall)
        updated.reconcile(1005)
        self.assertEqual(len(firewall.calls), 1)
        self.assertEqual(self.actions("ban")[0]["status"], "superseded")

    def test_allowlist_removal_failure_is_not_reported_as_released(self):
        engine, firewall = self.live()
        self.trigger(engine)
        engine.drain(1002)
        firewall.failures = 1
        updated = Engine(Config(allowlist=(self.ip,)), self.store, enforce=True, firewall=firewall)
        updated.reconcile(1003)
        self.assertIn(self.ip, firewall.entries)
        self.assertEqual(self.store.bans()[0]["state"], "releasing")
        self.assertIn("synthetic firewall failure", self.store.bans()[0]["last_error"])
        self.assertEqual(self.actions("unban")[0]["status"], "failed")
        self.assertEqual(self.actions("unban")[0]["retry_at"], 1005)
        updated.drain(1005)
        self.assertEqual(firewall.entries, {})
        self.assertEqual(self.store.bans()[0]["state"], "released")
        self.assertIsNone(self.store.bans()[0]["last_error"])

    def test_manual_unban_resets_prior_failures(self):
        engine, firewall = self.live()
        self.trigger(engine)
        engine.drain(1002)
        engine.unban(self.ip, 1003)
        self.assertEqual(firewall.entries, {})
        self.assertEqual(self.store.bans()[0]["state"], "released")
        engine.ingest(self.event("new", 1004), now=1004)
        engine.drain(1004)
        self.assertEqual(firewall.entries, {})
        self.assertEqual(len(self.actions("ban")), 1)
        self.assertEqual(sum(row["disposition"] == "reset" for row in self.store.events()), 3)

    def test_manual_unban_supersedes_failed_ban(self):
        engine, firewall = self.live()
        firewall.failures = 1
        self.trigger(engine)
        engine.drain(1002)
        engine.unban(self.ip, 1003)
        engine.drain(1005)
        self.assertEqual(self.actions("ban")[0]["status"], "superseded")
        self.assertEqual(firewall.entries, {})
        self.assertEqual([call[0] for call in firewall.calls], ["ban", "unban"])

    def test_queued_manual_unban_cannot_be_reversed_by_reconciliation(self):
        engine, firewall = self.live()
        self.trigger(engine)
        engine.drain(1002)
        engine.unban(self.ip, 1003, dispatch=False)
        # The firewall can be reset independently before the monitor drains the queue.
        firewall.entries.clear()
        engine.reconcile(1004)
        self.assertEqual(firewall.entries, {})
        self.assertEqual(self.store.bans()[0]["state"], "released")
        self.assertEqual(len(self.actions("ban")), 1)

    def test_enforcement_and_simulation_action_queues_are_separate(self):
        self.trigger()
        engine, firewall = self.live()
        engine.drain(1002)
        self.assertEqual(firewall.calls, [])
        self.assertEqual(self.actions("ban")[0]["status"], "pending")

    def test_slow_action_yields_without_installing_an_expired_queued_ban(self):
        engine, firewall = self.live()
        self.trigger(engine)
        self.trigger(engine, ip="192.0.2.11")
        with patch("ssh_brute_force_detector.engine.time.monotonic", side_effect=[0, 0, 5]):
            engine.drain(1121)
        self.assertEqual(len(firewall.calls), 1)
        engine.drain(1126)
        self.assertEqual(len(firewall.calls), 1)
        self.assertEqual(self.actions("ban")[1]["status"], "expired")

    def test_manual_unblock_during_inflight_ban_preserves_release_intent(self):
        engine, firewall = self.live()
        original_ban = firewall.ban
        def concurrent_ban(ip, seconds):
            original_ban(ip, seconds)
            engine.unban(ip, 1003, dispatch=False)
        firewall.ban = concurrent_ban
        self.trigger(engine)
        engine.drain(1002)
        self.assertEqual(self.store.bans()[0]["state"], "releasing")
        self.assertEqual(self.actions("ban")[0]["status"], "superseded")
        engine.reconcile(1004)
        self.assertEqual(self.store.bans()[0]["state"], "released")
        self.assertEqual(firewall.entries, {})

    def test_ban_capacity_does_not_displace_existing_ban(self):
        config = Config(threshold=3, max_bans=1)
        engine = Engine(config, self.store)
        self.trigger(engine)
        self.trigger(engine, ip="192.0.2.11")
        self.assertEqual([row["ip"] for row in self.store.bans()], [self.ip])
        self.assertEqual(self.store.status()["counters"]["ban_capacity_rejections"], 1)

    def test_maintenance_bounds_events_without_losing_pending_actions(self):
        config = Config(threshold=20, max_events=20, max_bans=10)
        engine = Engine(config, self.store)
        for index in range(25):
            engine.ingest(self.event(index, 1000 + index, ip=f"192.0.2.{index + 1}"), now=1000 + index)
        engine.maintenance(1025)
        self.assertEqual(self.store.status()["events_retained"], 20)
        self.assertEqual(self.store.status()["counters"]["events_evicted_capacity"], 5)


if __name__ == "__main__":
    unittest.main()
