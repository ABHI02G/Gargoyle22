"""Bounded, resumable input adapters for authentication files and journald.

File checkpoints identify a file, byte offset and content anchor. Rename rotation
is drained before the new path is followed. No tailer can guarantee recovery of
bytes deleted by copytruncate, rotation files removed before restart, or an
overwrite that restores identical anchored bytes; these limits are intentional.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
import re
import subprocess
from typing import BinaryIO
import uuid

from .models import InputRecord

LOG = logging.getLogger(__name__)
MAX_RECORDS = 1000
MAX_FILE_LINE = 65536
MAX_POLL_BYTES = 1024 * 1024
MAX_JOURNAL_LINE = 1024 * 1024
ANCHOR_BYTES = 256


class IngestionError(RuntimeError):
    """Input is unavailable, inconsistent, or no longer being followed."""


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _anchor(stream: BinaryIO, offset: int) -> str:
    position = stream.tell()
    try:
        start = max(0, offset - ANCHOR_BYTES)
        stream.seek(start)
        return _digest(stream.read(offset - start))
    finally:
        stream.seek(position)


class FileReader:
    """Follow a regular file; new installations start at EOF by default.

    Persist each yielded checkpoint *with* the corresponding processed record.
    ``from_start`` applies only when no checkpoint exists. Checkpoint path and
    source identity are validated, rather than silently trusting byte offsets.
    """

    def __init__(self, path: str | Path, checkpoint: dict | None = None, *, from_start: bool = False):
        self.path = Path(path).expanduser().resolve()
        self.source_key = "file:" + str(self.path)
        self._stream: BinaryIO | None = None
        self._generation = "0"
        self._partial = b""
        self._discarding = False
        self._line_start = 0
        self._anchor_offset = 0
        self._anchor_hash = _digest(b"")
        self._missing_reported = False
        if not self.path.is_file():
            raise FileNotFoundError(f"Authentication log is not a regular file: {self.path}")
        if checkpoint is not None:
            self._validate_checkpoint(checkpoint)
            candidate = self._find_checkpoint_file(checkpoint)
            if candidate is not None:
                self._open(candidate, offset=checkpoint["offset"], generation=checkpoint["generation"])
                if self._stream is not None and (
                    os.fstat(self._stream.fileno()).st_size < checkpoint["offset"]
                    or self._anchor_hash != checkpoint["anchor"]
                ):
                    LOG.warning("Log was truncated or rewritten since checkpoint; restarting current file: %s", self.path)
                    self._open(self.path, generation=uuid.uuid4().hex)
                else:
                    self._discarding = checkpoint.get("discard_partial", False)
            else:
                LOG.warning("Checkpoint log inode is no longer available; unread rotated history may be lost: %s", self.path)
                self._open(self.path)
        else:
            self._open(self.path)
            if not from_start:
                assert self._stream is not None
                self._stream.seek(0, os.SEEK_END)
                self._line_start = self._stream.tell()
                self._anchor_offset = self._line_start
                self._anchor_hash = _anchor(self._stream, self._anchor_offset)
                # If monitoring begins inside an unfinished record, ignore its
                # remaining suffix instead of treating it as a new log message.
                if self._line_start:
                    self._stream.seek(self._line_start - 1)
                    self._discarding = self._stream.read(1) != b"\n"
                    self._stream.seek(self._line_start)
        self.initial_checkpoint = self._checkpoint(discard_partial=self._discarding)

    def _validate_checkpoint(self, checkpoint: dict) -> None:
        if not isinstance(checkpoint, dict) or checkpoint.get("kind") != "file" or checkpoint.get("path") != str(self.path):
            raise IngestionError("File checkpoint belongs to a different source")
        for name in ("device", "inode", "offset"):
            if type(checkpoint.get(name)) is not int or checkpoint[name] < 0:
                raise IngestionError(f"Invalid file checkpoint {name}")
        if not isinstance(checkpoint.get("generation"), str) or not re.fullmatch(r"[A-Za-z0-9]{1,64}", checkpoint["generation"]):
            raise IngestionError("Invalid file checkpoint generation")
        if not isinstance(checkpoint.get("anchor"), str) or not re.fullmatch(r"[0-9a-f]{64}", checkpoint["anchor"]):
            raise IngestionError("Invalid file checkpoint content anchor")
        if type(checkpoint.get("discard_partial", False)) is not bool:
            raise IngestionError("Invalid file checkpoint partial-line flag")

    def _find_checkpoint_file(self, checkpoint: dict) -> Path | None:
        def matches(path: Path) -> bool:
            try:
                stat = path.stat()
                return path.is_file() and stat.st_dev == checkpoint["device"] and stat.st_ino == checkpoint["inode"]
            except FileNotFoundError:
                return False
        if matches(self.path):
            return self.path
        # Search only sibling rotation names, never arbitrary directories.
        for candidate in self.path.parent.glob(self.path.name + "*"):
            if matches(candidate):
                return candidate
        return None

    def _open(self, path: Path, *, offset: int = 0, generation: str = "0") -> None:
        stream = path.open("rb", buffering=0)
        if self._stream is not None:
            self._stream.close()
        self._stream = stream
        self._generation = generation
        self._partial = b""
        self._discarding = False
        self._stream.seek(offset)
        self._line_start = offset
        self._anchor_offset = offset
        self._anchor_hash = _anchor(self._stream, offset)

    def _checkpoint(self, *, discard_partial: bool = False) -> dict:
        assert self._stream is not None
        stat = os.fstat(self._stream.fileno())
        self._anchor_offset = self._stream.tell()
        self._anchor_hash = _anchor(self._stream, self._anchor_offset)
        return {
            "kind": "file", "path": str(self.path), "device": stat.st_dev,
            "inode": stat.st_ino, "offset": self._anchor_offset,
            "generation": self._generation, "anchor": self._anchor_hash,
            "discard_partial": discard_partial,
        }

    def poll(self) -> list[InputRecord]:
        if self._stream is None:
            raise IngestionError("File reader is closed")
        records: list[InputRecord] = []
        consumed = 0
        transitions = 0
        # A content anchor also catches common truncate-and-regrow cases that a
        # size-only test misses. It cannot catch arbitrary identical overwrites.
        stat = os.fstat(self._stream.fileno())
        if stat.st_size < self._stream.tell() or _anchor(self._stream, self._anchor_offset) != self._anchor_hash:
            LOG.warning("Log truncation/rewrite detected; starting a new file generation: %s", self.path)
            self._stream.seek(0)
            self._generation = uuid.uuid4().hex
            self._partial = b""
            self._discarding = False
            self._line_start = self._anchor_offset = 0
            self._anchor_hash = _digest(b"")
        while len(records) < MAX_RECORDS and consumed < MAX_POLL_BYTES:
            chunk = self._stream.readline(min(MAX_FILE_LINE + 1, MAX_POLL_BYTES - consumed))
            if not chunk:
                try:
                    current = self.path.stat()
                    self._missing_reported = False
                except FileNotFoundError:
                    if not self._missing_reported:
                        LOG.warning("Log path temporarily absent; retaining its open descriptor: %s", self.path)
                        self._missing_reported = True
                    break
                opened = os.fstat(self._stream.fileno())
                if (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino):
                    if self._partial or self._discarding:
                        LOG.warning("Discarding incomplete final line in rotated log: %s", self.path)
                    try:
                        self._open(self.path)
                    except FileNotFoundError:
                        break
                    transitions += 1
                    if transitions > 4:  # avoid spinning during rapid rotation
                        break
                    continue
                break
            consumed += len(chunk)
            complete = chunk.endswith(b"\n")
            if not self._discarding:
                self._partial += chunk
                if len(self._partial) > MAX_FILE_LINE:
                    LOG.warning("Ignoring an oversized authentication log line: %s", self.path)
                    self._partial = b""
                    self._discarding = True
            if not complete:
                continue
            raw = self._partial
            checkpoint = self._checkpoint()
            identity = f"{self.source_key}:{checkpoint['device']}:{checkpoint['inode']}:{self._generation}:{self._line_start}:".encode()
            event_id = "file:" + _digest(identity + raw)
            # An empty record advances the checkpoint for an oversized line or
            # the suffix of a pre-existing incomplete line. Parsers ignore it.
            text = "" if self._discarding else raw.decode("utf-8", errors="replace").rstrip("\r\n")
            records.append(InputRecord(text, event_id, checkpoint))
            self._partial = b""
            self._discarding = False
            self._line_start = self._stream.tell()
        self._anchor_offset = self._stream.tell()
        self._anchor_hash = _anchor(self._stream, self._anchor_offset)
        return records

    def close(self) -> None:
        if self._stream is not None:
            self._stream.close()
            self._stream = None


class JournalReader:
    """Follow journalctl JSON output without blocking the monitor loop.

    A missing saved cursor is an explicit reader error; the caller can choose
    recovery policy instead of silently replaying retained history.
    """

    def __init__(self, unit: str = "ssh.service", checkpoint: dict | None = None, *, from_start: bool = False):
        if not isinstance(unit, str) or not re.fullmatch(r"[A-Za-z0-9@_.:-]{1,190}\.service", unit):
            raise IngestionError("Journal unit must be a service name, such as ssh.service")
        self.unit = unit
        self.source_key = "journal:" + unit
        self._buffer = b""
        self._stderr = b""
        self._discarding = False
        self._closed = False
        command = ["journalctl", "--unit=" + unit, "--output=json", "--no-pager", "--follow", "--quiet", "--all"]
        if checkpoint is not None:
            if not isinstance(checkpoint, dict) or checkpoint.get("kind") != "journal" or checkpoint.get("unit") != unit:
                raise IngestionError("Journal checkpoint belongs to a different source")
            if "cursor" in checkpoint:
                cursor = checkpoint["cursor"]
                if not isinstance(cursor, str) or not cursor or len(cursor) > 4096 or any(ord(c) < 32 for c in cursor):
                    raise IngestionError("Invalid journal checkpoint cursor")
                command.extend(["--after-cursor=" + cursor, "--no-tail"])
            else:
                since = checkpoint.get("since")
                try:
                    if not isinstance(since, str) or len(since) > 64:
                        raise ValueError("invalid timestamp")
                    datetime.strptime(since, "%Y-%m-%d %H:%M:%S.%f UTC")
                except ValueError as exc:
                    raise IngestionError("Invalid journal startup timestamp") from exc
                command.extend(["--since=" + since, "--no-tail"])
            self.initial_checkpoint = dict(checkpoint)
        else:
            # Persist a starting timestamp before a first event/cursor exists.
            # This closes the quiet-start/restart gap left by --lines=0.
            start = datetime(1970, 1, 1, tzinfo=timezone.utc) if from_start else datetime.now(timezone.utc)
            since = start.strftime("%Y-%m-%d %H:%M:%S.%f UTC")
            self.initial_checkpoint = {"kind": "journal", "unit": unit, "since": since}
            command.extend(["--since=" + since, "--no-tail"])
        try:
            self._process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        except OSError as exc:
            raise IngestionError(f"Cannot start journalctl: {exc}") from exc
        assert self._process.stdout is not None and self._process.stderr is not None
        os.set_blocking(self._process.stdout.fileno(), False)
        os.set_blocking(self._process.stderr.fileno(), False)

    def poll(self) -> list[InputRecord]:
        if self._closed:
            raise IngestionError("Journal reader is closed")
        assert self._process.stdout is not None and self._process.stderr is not None
        # Drain stderr too, so journalctl cannot stall on a full error pipe.
        for _ in range(16):
            try:
                chunk = os.read(self._process.stderr.fileno(), 4096)
            except BlockingIOError:
                break
            if not chunk:
                break
            self._stderr = (self._stderr + chunk)[-8192:]
        records: list[InputRecord] = []
        consumed = 0
        while len(records) < MAX_RECORDS:
            newline = self._buffer.find(b"\n")
            if newline >= 0:
                raw, self._buffer = self._buffer[:newline], self._buffer[newline + 1:]
                if self._discarding:
                    self._discarding = False
                    continue
                if len(raw) > MAX_JOURNAL_LINE:
                    LOG.warning("Ignoring an oversized journal record")
                    continue
                if not raw.strip():
                    continue
                try:
                    data = json.loads(raw)
                except (ValueError, UnicodeDecodeError) as exc:
                    raise IngestionError("journalctl emitted a malformed JSON record") from exc
                cursor = data.get("__CURSOR") if isinstance(data, dict) else None
                if not isinstance(cursor, str) or not cursor or len(cursor) > 4096 or any(ord(c) < 32 for c in cursor):
                    raise IngestionError("Journal record has no valid cursor; cannot checkpoint safely")
                checkpoint = {"kind": "journal", "unit": self.unit, "cursor": cursor}
                records.append(InputRecord(raw.decode("utf-8"), "journal:" + _digest(cursor.encode()), checkpoint))
                continue
            if len(self._buffer) > MAX_JOURNAL_LINE:
                LOG.warning("Ignoring an oversized journal record")
                self._buffer = b""
                self._discarding = True
            if consumed >= MAX_POLL_BYTES:
                break
            try:
                chunk = os.read(self._process.stdout.fileno(), min(65536, MAX_POLL_BYTES - consumed))
            except BlockingIOError:
                break
            if not chunk:
                break
            consumed += len(chunk)
            self._buffer += chunk
        code = self._process.poll()
        if code is not None and not records and consumed < MAX_POLL_BYTES:
            message = self._stderr.decode("utf-8", errors="replace").strip()
            if self._buffer:
                message = "incomplete JSON record; " + message
            raise IngestionError(f"journalctl stopped (exit {code}): {message or 'no diagnostic available'}")
        return records

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._process.poll() is None:
            self._process.terminate()
            try:
                self._process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self._process.kill()
                self._process.wait(timeout=2)
        if self._process.stdout is not None:
            self._process.stdout.close()
        if self._process.stderr is not None:
            self._process.stderr.close()
