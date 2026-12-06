import contextlib
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from ssh_brute_force_detector.cli import main
from ssh_brute_force_detector.storage import Store


ROOT = Path(__file__).resolve().parents[1]


def invoke(*args):
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        status = main(list(args))
    return status, [json.loads(line) for line in output.getvalue().splitlines() if line.strip()]


class CliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_demo_never_calls_live_firewall(self):
        with patch("ssh_brute_force_detector.firewall.NftFirewall") as firewall:
            code, output = invoke("demo")
        self.assertEqual(code, 0)
        firewall.assert_not_called()
        summary = output[-1]
        self.assertEqual(summary["counters"]["detections"], 2)
        self.assertEqual(summary["counters"]["simulated_actions"], 2)
        self.assertEqual({ban["ip"] for ban in summary["bans"]}, {"203.0.113.10", "2001:db8::10"})

    def test_generated_lab_replay_and_mapped_address_unban(self):
        lab = self.root / "lab"
        with patch("ssh_brute_force_detector.firewall.NftFirewall") as firewall:
            self.assertEqual(invoke("init-lab", str(lab))[0], 0)
            original = (lab / "auth.log").read_bytes()
            self.assertEqual(invoke("init-lab", str(lab))[0], 1)
            self.assertEqual((lab / "auth.log").read_bytes(), original)
            database = lab / "replay.sqlite3"
            code, output = invoke("replay", str(lab / "auth.log"), "--output-db", str(database))
            self.assertEqual(code, 0)
            summary = next(x for x in output if x.get("type") == "replay_summary")
            self.assertEqual(summary["events_retained"], 17)
            self.assertEqual(summary["counters"]["detections"], 2)
            config = lab / "inspect.toml"
            config.write_text('[monitor]\ndatabase="replay.sqlite3"\n')
            code, output = invoke("--config", str(config), "unban", "::ffff:203.0.113.10")
            self.assertEqual(code, 0, output)
            self.assertEqual(output[-1]["ip"], "203.0.113.10")
            self.assertEqual(output[-1]["unban"], "complete")
            firewall.assert_not_called()

    def test_journal_timeout_is_reported_as_json_error(self):
        config = self.root / "journal.toml"
        config.write_text('[monitor]\nsource="journal"\n')
        with patch("shutil.which", return_value="/usr/bin/journalctl"), patch(
            "subprocess.run", side_effect=subprocess.TimeoutExpired("journalctl", 10)
        ):
            code, output = invoke("--config", str(config), "check")
        self.assertEqual(code, 1)
        self.assertEqual(output[-1]["type"], "error")
        self.assertIn("timed out", output[-1]["error"])

    def test_replay_saved_state_and_readonly_commands(self):
        database = self.root / "replay.sqlite3"
        config = self.root / "config.toml"
        config.write_text('[monitor]\ndatabase="replay.sqlite3"\n')
        with patch("ssh_brute_force_detector.firewall.NftFirewall") as firewall:
            code, output = invoke("replay", str(ROOT / "examples/auth.log"), "--output-db", str(database))
            self.assertEqual(code, 0)
            firewall.assert_not_called()
        code, output = invoke("--config", str(config), "status")
        self.assertEqual(code, 0)
        self.assertEqual(output[-1]["events_retained"], 17)
        code, output = invoke("--config", str(config), "events", "--limit", "2")
        self.assertEqual(len(output[-1]["events"]), 2)
        exported = self.root / "audit.json"
        code, output = invoke("--config", str(config), "export", str(exported))
        self.assertEqual(code, 0)
        snapshot = json.loads(exported.read_text())
        self.assertEqual(len(snapshot["events"]), 17)
        self.assertEqual(len(snapshot["actions"]), 2)
        self.assertEqual(invoke("--config", str(config), "export", str(exported))[0], 1)

    def test_replay_refuses_existing_and_operational_database(self):
        target = self.root / "data.sqlite3"
        target.write_bytes(b"preserve me")
        self.assertEqual(invoke("replay", str(ROOT / "examples/auth.log"), "--output-db", str(target))[0], 1)
        self.assertEqual(target.read_bytes(), b"preserve me")
        config = self.root / "config.toml"
        config.write_text('[monitor]\ndatabase="live.sqlite3"\n')
        code, output = invoke("--config", str(config), "replay", str(ROOT / "examples/auth.log"), "--output-db", str(self.root / "live.sqlite3"))
        self.assertEqual(code, 1)
        self.assertIn("operational database", output[-1]["error"])

    def test_config_generation_never_overwrites(self):
        path = self.root / "config.toml"
        self.assertEqual(invoke("init-config", str(path))[0], 0)
        first = path.read_text()
        self.assertEqual(invoke("init-config", str(path))[0], 1)
        self.assertEqual(path.read_text(), first)

    def test_bad_reference_time_is_error(self):
        code, output = invoke("replay", str(ROOT / "examples/auth.log"), "--reference-time", "2026-11-29T12:00:00")
        self.assertEqual(code, 1)
        self.assertIn("timezone", output[-1]["error"])

    def test_replay_rejects_backwards_timestamps(self):
        path = self.root / "backwards.log"
        path.write_text("2026-11-29T12:00:01Z lab sshd[1]: Failed password for a from 203.0.113.10 port 1234 ssh2\n2026-11-29T12:00:00Z lab sshd[1]: Failed password for a from 203.0.113.10 port 1234 ssh2\n")
        code, output = invoke("replay", str(path))
        self.assertEqual(code, 1)
        self.assertIn("chronological", output[-1]["error"])

    def test_unknown_state_does_not_create_database(self):
        config = self.root / "config.toml"
        config.write_text('[monitor]\ndatabase="missing.sqlite3"\n')
        self.assertEqual(invoke("--config", str(config), "status")[0], 1)
        self.assertFalse((self.root / "missing.sqlite3").exists())

    @unittest.skipUnless(sys.platform == "linux", "Live monitor integration requires Linux")
    def test_monitor_restart_manual_unblock_and_single_instance(self):
        log = self.root / "auth.log"
        log.write_text("")
        config = self.root / "config.toml"
        config.write_text('[monitor]\npath="auth.log"\ndatabase="state.sqlite3"\npoll_seconds=0.05\n[detection]\nthreshold=3\n')
        command = [sys.executable, "-m", "ssh_brute_force_detector", "--config", str(config), "monitor"]
        output_path = self.root / "monitor.jsonl"

        def wait_for(predicate, process):
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if predicate():
                    return
                if process.poll() is not None:
                    self.fail(output_path.read_text())
                time.sleep(0.02)
            self.fail("Monitor did not reach expected state: " + output_path.read_text())

        def messages():
            return [json.loads(line) for line in output_path.read_text().splitlines() if line.startswith("{")]

        for run in range(2):
            with output_path.open("w") as output:
                process = subprocess.Popen(command, cwd=ROOT, stdout=output, stderr=subprocess.STDOUT)
                try:
                    wait_for(lambda: any(x.get("type") == "monitor_started" for x in messages()), process)
                    if run == 0:
                        duplicate = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=5)
                        self.assertEqual(duplicate.returncode, 1)
                        self.assertIn("already holds", duplicate.stdout)
                        timestamp = datetime.now(timezone.utc).isoformat()
                        with log.open("a") as stream:
                            for n in range(3):
                                stream.write(f"{timestamp} lab sshd[{n}]: Failed password for admin from 203.0.113.10 port 1234 ssh2\n")
                        wait_for(lambda: any(x.get("type") == "action" and x.get("operation") == "ban" for x in messages()), process)
                        unban = subprocess.run([sys.executable, "-m", "ssh_brute_force_detector", "--config", str(config), "unban", "203.0.113.10"], cwd=ROOT, capture_output=True, text=True, timeout=5)
                        self.assertEqual(unban.returncode, 0, unban.stdout)
                        wait_for(lambda: any(x.get("type") == "action" and x.get("operation") == "unban" for x in messages()), process)
                    else:
                        # A clean restart must not replay/reset already consumed failures.
                        time.sleep(0.15)
                        self.assertFalse(any(x.get("type") == "detection" for x in messages()))
                finally:
                    process.terminate()
                    process.wait(timeout=5)
                    if process.poll() is None:
                        process.kill()
                self.assertEqual(process.returncode, 0, output_path.read_text())
        store = Store(str(self.root / "state.sqlite3"))
        try:
            status = store.status()
            self.assertEqual(status["events_retained"], 3)
            self.assertEqual(status["counters"]["detections"], 1)
            self.assertEqual(status["bans"][0]["state"], "released")
            self.assertEqual(status["health"]["monitor"]["state"], "stopped")
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()
