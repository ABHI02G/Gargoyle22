import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ssh_brute_force_detector.ingestion import FileReader, IngestionError, JournalReader, MAX_FILE_LINE, MAX_RECORDS


class FileReaderTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "auth.log"
        self.path.write_bytes(b"")

    def reader(self, checkpoint=None, **kwargs):
        result = FileReader(self.path, checkpoint, **kwargs)
        self.addCleanup(result.close)
        return result

    def append(self, text):
        with self.path.open("ab") as stream:
            stream.write(text)

    def test_initial_tail_does_not_replay_history(self):
        self.path.write_bytes(b"old\n")
        reader = self.reader()
        self.assertEqual(reader.poll(), [])
        self.append(b"new\n")
        self.assertEqual([record.text for record in reader.poll()], ["new"])

    def test_initial_checkpoint_recovers_events_written_during_downtime(self):
        self.path.write_bytes(b"old\n")
        reader = self.reader()
        checkpoint = reader.initial_checkpoint
        reader.close()
        self.append(b"during downtime\n")
        resumed = self.reader(checkpoint)
        self.assertEqual([r.text for r in resumed.poll()], ["during downtime"])

    def test_initial_checkpoint_preserves_ignored_partial_line(self):
        self.path.write_bytes(b"old unfinished")
        reader = self.reader()
        checkpoint = reader.initial_checkpoint
        self.assertTrue(checkpoint["discard_partial"])
        reader.close()
        self.append(b" suffix\nnew\n")
        resumed = self.reader(checkpoint)
        rows = resumed.poll()
        self.assertEqual([r.text for r in rows], ["", "new"])
        self.assertFalse(rows[0].checkpoint["discard_partial"])
        resumed_again = self.reader(rows[0].checkpoint)
        self.assertEqual([r.text for r in resumed_again.poll()], ["new"])

    def test_from_start_and_resume_checkpoint(self):
        self.path.write_bytes(b"one\ntwo\nthree\n")
        reader = self.reader(from_start=True)
        rows = reader.poll()
        resumed = self.reader(rows[0].checkpoint)
        replayed = resumed.poll()
        self.assertEqual([r.text for r in replayed], ["two", "three"])
        self.assertEqual([r.event_id for r in replayed], [r.event_id for r in rows[1:]])
        self.assertEqual(reader.source_key, "file:" + str(self.path.resolve()))

    def test_identical_lines_have_distinct_ids_by_position(self):
        self.path.write_bytes(b"same\nsame\n")
        rows = self.reader(from_start=True).poll()
        self.assertNotEqual(rows[0].event_id, rows[1].event_id)

    def test_partial_line_is_retained_until_complete(self):
        reader = self.reader(from_start=True)
        self.append(b"par")
        self.assertEqual(reader.poll(), [])
        self.append(b"tial\n")
        rows = reader.poll()
        self.assertEqual([r.text for r in rows], ["partial"])
        self.assertEqual(rows[0].checkpoint["offset"], 8)

    def test_starting_at_eof_of_partial_line_ignores_its_suffix(self):
        self.path.write_bytes(b"existing partial")
        reader = self.reader()
        self.append(b" suffix\nnext\n")
        self.assertEqual([r.text for r in reader.poll()], ["", "next"])

    def test_rename_rotation_drains_old_file_then_new_file(self):
        self.path.write_bytes(b"first\n")
        reader = self.reader(from_start=True)
        self.assertEqual([r.text for r in reader.poll()], ["first"])
        self.append(b"last old\n")
        self.path.rename(self.path.with_suffix(".log.1"))
        self.path.write_bytes(b"first new\n")
        rows = reader.poll()
        self.assertEqual([r.text for r in rows], ["last old", "first new"])
        self.assertNotEqual(rows[0].checkpoint["inode"], rows[1].checkpoint["inode"])

    def test_restart_finds_rotated_inode_and_drains_saved_position(self):
        self.path.write_bytes(b"saved\nunread\n")
        rows = self.reader(from_start=True).poll()
        self.path.rename(self.path.with_suffix(".log.1"))
        self.path.write_bytes(b"new file\n")
        reader = self.reader(rows[0].checkpoint)
        result = reader.poll()
        self.assertEqual([r.text for r in result], ["unread", "new file"])
        self.assertEqual(result[0].event_id, rows[1].event_id)

    def test_missing_rotated_inode_warns_and_reads_current_file(self):
        self.path.write_bytes(b"saved\n")
        row = self.reader(from_start=True).poll()[0]
        self.path.rename(self.path.with_suffix(".log.gone"))
        self.path.write_bytes(b"current\n")
        self.path.with_suffix(".log.gone").unlink()
        with self.assertLogs("ssh_brute_force_detector.ingestion", level="WARNING"):
            reader = self.reader(row.checkpoint)
        self.assertEqual([r.text for r in reader.poll()], ["current"])

    def test_copytruncate_resets_offset_and_generation(self):
        self.path.write_bytes(b"long original line\n")
        reader = self.reader(from_start=True)
        old = reader.poll()[0]
        self.path.write_bytes(b"new\n")
        with self.assertLogs("ssh_brute_force_detector.ingestion", level="WARNING"):
            rows = reader.poll()
        self.assertEqual([r.text for r in rows], ["new"])
        self.assertNotEqual(old.checkpoint["generation"], rows[0].checkpoint["generation"])

    def test_truncate_and_regrow_detected_by_anchor(self):
        self.path.write_bytes(b"before\n")
        reader = self.reader(from_start=True)
        reader.poll()
        self.path.write_bytes(b"afterwards\nnext\n")
        with self.assertLogs("ssh_brute_force_detector.ingestion", level="WARNING"):
            rows = reader.poll()
        self.assertEqual([r.text for r in rows], ["afterwards", "next"])

    def test_restart_rejects_stale_anchor_after_rewrite(self):
        self.path.write_bytes(b"before\n")
        row = self.reader(from_start=True).poll()[0]
        self.path.write_bytes(b"afterwards\n")
        with self.assertLogs("ssh_brute_force_detector.ingestion", level="WARNING"):
            reader = self.reader(row.checkpoint)
        self.assertEqual([r.text for r in reader.poll()], ["afterwards"])

    def test_truncating_incomplete_line_does_not_join_unrelated_fragments(self):
        reader = self.reader(from_start=True)
        self.path.write_bytes(b"unfinished")
        reader.poll()
        self.path.write_bytes(b"replacement line\n")
        with self.assertLogs("ssh_brute_force_detector.ingestion", level="WARNING"):
            rows = reader.poll()
        self.assertEqual([r.text for r in rows], ["replacement line"])

    def test_temporary_missing_path_retains_open_descriptor(self):
        reader = self.reader(from_start=True)
        self.append(b"old\n")
        self.path.rename(self.path.with_suffix(".log.1"))
        with self.assertLogs("ssh_brute_force_detector.ingestion", level="WARNING"):
            self.assertEqual([r.text for r in reader.poll()], ["old"])
        self.path.write_bytes(b"new\n")
        self.assertEqual([r.text for r in reader.poll()], ["new"])

    def test_oversized_line_is_discarded_without_losing_next_line(self):
        self.path.write_bytes(b"x" * (MAX_FILE_LINE * 2) + b"\nvalid\n")
        reader = self.reader(from_start=True)
        with self.assertLogs("ssh_brute_force_detector.ingestion", level="WARNING"):
            rows = reader.poll()
        self.assertEqual([r.text for r in rows], ["", "valid"])
        self.assertEqual(rows[-1].checkpoint["offset"], self.path.stat().st_size)

    def test_poll_is_bounded(self):
        self.path.write_bytes(b"line\n" * (MAX_RECORDS + 5))
        reader = self.reader(from_start=True)
        self.assertEqual(len(reader.poll()), MAX_RECORDS)
        self.assertEqual(len(reader.poll()), 5)

    def test_malformed_checkpoint_and_missing_source_are_explicit_errors(self):
        with self.assertRaises(IngestionError):
            self.reader({"kind": "journal"})
        self.path.unlink()
        with self.assertRaises(FileNotFoundError):
            self.reader()

    def test_closed_reader_reports_error(self):
        reader = self.reader()
        reader.close()
        with self.assertRaises(IngestionError):
            reader.poll()


class FakeProcess:
    def __init__(self):
        out_read, self.out_write = os.pipe()
        err_read, self.err_write = os.pipe()
        self.stdout = os.fdopen(out_read, "rb", buffering=0)
        self.stderr = os.fdopen(err_read, "rb", buffering=0)
        self.code = None

    def poll(self):
        return self.code

    def terminate(self):
        self.code = -15

    def wait(self, timeout=None):
        return self.code

    def kill(self):
        self.code = -9

    def cleanup(self):
        for descriptor in (self.out_write, self.err_write):
            os.close(descriptor)
        self.stdout.close()
        self.stderr.close()


class JournalReaderTests(unittest.TestCase):
    def reader(self, checkpoint=None, **kwargs):
        process = FakeProcess()
        self.addCleanup(process.cleanup)
        with patch("ssh_brute_force_detector.ingestion.subprocess.Popen", return_value=process) as popen:
            reader = JournalReader(checkpoint=checkpoint, **kwargs)
        self.addCleanup(reader.close)
        return reader, process, popen.call_args.args[0]

    def test_default_command_starts_at_persistable_current_time(self):
        reader, _, args = self.reader()
        self.assertIn("--since=" + reader.initial_checkpoint["since"], args)
        self.assertIn("--no-tail", args)
        self.assertEqual(reader.source_key, "journal:ssh.service")
        self.assertEqual(reader.poll(), [])

    def test_initial_checkpoint_reuses_start_time_until_cursor_available(self):
        reader, _, _ = self.reader()
        checkpoint = reader.initial_checkpoint
        resumed, _, args = self.reader(checkpoint)
        self.assertEqual(resumed.initial_checkpoint, checkpoint)
        self.assertIn("--since=" + checkpoint["since"], args)
        self.assertNotIn("--lines=0", args)

    def test_invalid_start_time_rejected(self):
        with self.assertRaises(IngestionError):
            JournalReader(checkpoint={"kind": "journal", "unit": "ssh.service", "since": "invalid"})

    def test_resume_uses_exact_cursor_and_does_not_skip_backlog(self):
        checkpoint = {"kind": "journal", "unit": "ssh.service", "cursor": "s=abc;i=123"}
        _, _, args = self.reader(checkpoint)
        self.assertIn("--after-cursor=s=abc;i=123", args)
        self.assertIn("--no-tail", args)
        self.assertNotIn("--lines=0", args)

    def test_partial_record_and_stable_cursor_identity(self):
        reader, process, _ = self.reader()
        raw = json.dumps({"__CURSOR": "cursor-1", "MESSAGE": "test"}).encode() + b"\n"
        os.write(process.out_write, raw[:10])
        self.assertEqual(reader.poll(), [])
        os.write(process.out_write, raw[10:])
        row = reader.poll()[0]
        self.assertEqual(row.checkpoint["cursor"], "cursor-1")
        os.write(process.out_write, raw)
        self.assertEqual(row.event_id, reader.poll()[0].event_id)

    def test_invalid_checkpoint_or_unit_rejected_before_process(self):
        for checkpoint in ({"kind": "file"}, {"kind": "journal", "unit": "ssh.service", "cursor": "bad\nvalue"}):
            with self.assertRaises(IngestionError):
                JournalReader(checkpoint=checkpoint)
        with self.assertRaises(IngestionError):
            JournalReader(unit="../../bad")

    def test_missing_journalctl_is_actionable_error(self):
        with patch("ssh_brute_force_detector.ingestion.subprocess.Popen", side_effect=FileNotFoundError("not installed")):
            with self.assertRaisesRegex(IngestionError, "Cannot start journalctl"):
                JournalReader()

    def test_subprocess_failure_reports_stderr(self):
        reader, process, _ = self.reader()
        os.write(process.err_write, b"Permission denied")
        process.code = 1
        with self.assertRaisesRegex(IngestionError, "Permission denied"):
            reader.poll()

    def test_record_without_cursor_is_rejected(self):
        reader, process, _ = self.reader()
        os.write(process.out_write, b'{"MESSAGE":"test"}\n')
        with self.assertRaisesRegex(IngestionError, "valid cursor"):
            reader.poll()

    def test_exited_process_with_partial_json_does_not_hang(self):
        reader, process, _ = self.reader()
        os.write(process.out_write, b'{"unfinished":')
        process.code = 1
        with self.assertRaisesRegex(IngestionError, "incomplete JSON"):
            reader.poll()


if __name__ == "__main__":
    unittest.main()
