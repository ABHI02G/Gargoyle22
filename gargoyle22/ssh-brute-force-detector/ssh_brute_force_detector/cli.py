"""Command-line entry point. Replay and demo never construct a live firewall."""

import argparse
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import json
import logging
import os
from pathlib import Path
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time

from . import __version__
from .config import Config, ConfigError, DEFAULT_CONFIG, load_config
from .engine import Engine
from .locking import AlreadyRunning, RunLock
from .parser import ParseError, parse_line
from .storage import Store


def emit(message):
    print(json.dumps(message, ensure_ascii=True, sort_keys=True), flush=True)


def arguments():
    parser = argparse.ArgumentParser(description="Detect suspected SSH brute force. Dry-run by default.")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--config", help="TOML file; relative paths resolve beside this file")
    commands = parser.add_subparsers(dest="command", required=True)
    lab = commands.add_parser("init-lab", help="Create a local synthetic lab in a NEW directory")
    lab.add_argument("directory")
    commands.add_parser("ui", help="Open the interactive setup and monitoring console")
    setup = commands.add_parser("setup", help="Interactive wizard: create a NEW configuration")
    setup.add_argument("path", nargs="?", default="config.local.toml")
    dash = commands.add_parser("dashboard", help="View stored events, bans and monitor heartbeat")
    dash.add_argument("--once", action="store_true", help="Print one read-only JSON snapshot")
    commands.add_parser("demo", help="Run a built-in synthetic demo without privileges")
    replay = commands.add_parser("replay", help="Evaluate historical logs in an isolated dry-run database")
    replay.add_argument("log")
    replay.add_argument("--output-db", help="Preserve replay results in a NEW database; must not already exist")
    replay.add_argument("--reference-time", help="Timezone-aware ISO8601 date for yearless syslog timestamps")
    commands.add_parser("check", help="Check configuration and log-source prerequisites without firewall changes")
    monitor = commands.add_parser("monitor", help="Follow live logs; simulate responses unless --enforce is supplied")
    monitor.add_argument("--enforce", action="store_true", help="Enable privileged helper and actual SSH firewall blocks")
    commands.add_parser("status", help="Show stored counters, health and bans")
    commands.add_parser("bans", help="List stored active, pending and historical bans")
    events = commands.add_parser("events", help="Show the most recent parsed events")
    events.add_argument("--limit", type=int, default=20)
    unban = commands.add_parser("unban", help="Remove an IP's managed ban and reset its counted failures")
    unban.add_argument("ip")
    export = commands.add_parser("export", help="Write an audit snapshot to a new JSON file")
    export.add_argument("path")
    init = commands.add_parser("init-config", help="Create a starter TOML file without overwriting")
    init.add_argument("path")
    return parser


def _reference(value):
    if not value:
        return datetime.now(timezone.utc)
    date = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if date.tzinfo is None:
        raise ValueError("reference-time must include an explicit timezone, for example 2026-11-29T12:00:00Z")
    return date


def replay_lines(lines, config, store, *, reference=None, source="replay"):
    engine = Engine(config, store, emit=emit)
    reference = reference or datetime.now(timezone.utc)
    watermark = None
    for number, line in enumerate(lines, 1):
        event_id = hashlib.sha256(f"{source}:{number}:{line}".encode()).hexdigest()
        try:
            event = parse_line(line, event_id, now=reference, timezone=config.timezone)
        except ParseError as exc:
            engine.ingest(None, now=watermark or reference.timestamp(), parse_error=str(exc))
            continue
        now = event.timestamp if event else (watermark or reference.timestamp())
        if event is not None:
            if watermark is not None and now < watermark:
                raise ValueError(f"Replay requires chronological events; timestamp goes backwards at line {number}")
            watermark = now
            reference = datetime.fromtimestamp(now, timezone.utc)
        engine.ingest(event, now=now)
        engine.drain(now)
        if number % 500 == 0:
            engine.maintenance(now)
    if watermark is not None:
        engine.maintenance(watermark)
    result = store.status()
    result.update({"type": "replay_summary", "mode": "dry-run", "synthetic_or_historical": True, "evaluated_at": watermark})
    emit(result)
    return result


def demo(config):
    base = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc).timestamp()
    lines = []
    # Intentionally include related invalid-user messages that must not count twice.
    scenarios = [("203.0.113.10", "admin", 5), ("198.51.100.20", "student", 2), ("2001:db8::10", "root", 5), ("127.0.0.1", "local", 5)]
    second = 0
    for ip, user, count in scenarios:
        for _ in range(count):
            timestamp = datetime.fromtimestamp(base + second, timezone.utc).isoformat()
            lines.extend([f"{timestamp} lab sshd[123]: Invalid user {user} from {ip} port 42000\n", f"{timestamp} lab sshd[123]: Failed password for invalid user {user} from {ip} port 42000 ssh2\n"])
            second += 1
    # A standalone demo always has a known, repeatable threshold and isolated state.
    config = replace(config, threshold=5, window_seconds=600, ban_seconds=600, allowlist=("127.0.0.0/8", "::1/128"))
    with tempfile.TemporaryDirectory(prefix="ssh-guard-demo-") as directory:
        store = Store(str(Path(directory) / "demo.sqlite3"))
        try:
            emit({"type": "demo_start", "detail": "Synthetic data; no firewall changes. Expected: two simulated bans, benign source below threshold, loopback exempt."})
            return replay_lines(lines, config, store, reference=datetime.fromtimestamp(base, timezone.utc), source="demo")
        finally:
            store.close()


def check(config):
    checks = {"configuration": "valid", "mode_default": "dry-run", "source": config.source, "database": config.database}
    if config.source == "file":
        with Path(config.path).open("rb") as stream:
            stream.read(0)
        checks["log_source"] = config.path
    else:
        import subprocess
        executable = shutil.which("journalctl")
        if not executable:
            raise ValueError("journalctl not found; journal monitoring requires Linux with systemd")
        result = subprocess.run([executable, "--unit", config.journal_unit, "--no-pager", "--output=json", "--lines=1"], capture_output=True, text=True, timeout=10)
        if result.returncode:
            raise ValueError(f"Cannot read journal: {result.stderr.strip()}")
        checks["log_source"] = config.journal_unit
        checks["journal_note"] = "No recent entries" if not result.stdout.strip() else "Recent entry accessible"
        if result.stderr.strip():
            checks["journal_warning"] = result.stderr.strip()
    checks["helper_installed"] = Path(config.helper_path).is_file()
    checks["enforcement_note"] = "Helper policy and sudo permissions are checked when monitor --enforce starts; no firewall changes made by check."
    emit(checks)


def monitor(config, enforce):
    from .firewall import NftFirewall
    from .ingestion import FileReader, JournalReader
    if sys.platform != "linux":
        raise ValueError("Live monitoring is supported on Linux; use demo or replay on this platform")
    stop = threading.Event()
    old_handlers = {}
    reader = None
    store = None
    with RunLock(config.database):
        try:
            for signum in (signal.SIGINT, signal.SIGTERM):
                old_handlers[signum] = signal.signal(signum, lambda *_: stop.set())
            store = Store(config.database)
            mode = "enforce" if enforce else "dry-run"
            firewall = NftFirewall(config.helper_path) if enforce else None
            if firewall:
                firewall.check()
            engine = Engine(config, store, enforce=enforce, firewall=firewall, emit=emit)
            source = "file:" + str(Path(config.path).resolve()) if config.source == "file" else "journal:" + config.journal_unit
            checkpoint = store.checkpoint(source)
            reader = FileReader(config.path, checkpoint=checkpoint, from_start=config.from_start) if config.source == "file" else JournalReader(config.journal_unit, checkpoint=checkpoint, from_start=config.from_start)
            if reader.source_key != source:
                raise ValueError("Log reader source identity mismatch")
            if checkpoint is None:
                # Save the initial position even if no new event arrives during
                # this run; otherwise a later restart would skip downtime logs.
                with store.transaction():
                    store.save_checkpoint(source, reader.initial_checkpoint)
            engine.reconcile(time.time())
            with store.transaction():
                store.health("monitor", {"state": "running", "pid": os.getpid(), "mode": mode, "source": source, "started_at": time.time()})
            emit({"type": "monitor_started", "mode": mode, "source": source, "database": config.database})
            last_maintenance = 0.0
            last_reconcile = time.monotonic()
            while not stop.is_set():
                processed = 0
                for record in reader.poll():
                    current = time.time()
                    try:
                        event = parse_line(record.text, record.event_id, now=datetime.fromtimestamp(current, timezone.utc), timezone=config.timezone)
                    except ParseError as exc:
                        engine.ingest(None, now=current, source=source, checkpoint=record.checkpoint, parse_error=str(exc))
                    else:
                        engine.ingest(event, now=current, source=source, checkpoint=record.checkpoint)
                    engine.drain(time.time())
                    processed += 1
                    if processed % 100 == 0:
                        engine.maintenance(time.time())
                    if stop.is_set():
                        break
                monotonic = time.monotonic()
                if monotonic - last_maintenance >= 1:
                    engine.maintenance(time.time())
                    with store.transaction():
                        store.health("heartbeat_at", time.time())
                    last_maintenance = monotonic
                if enforce and monotonic - last_reconcile >= 60:
                    try:
                        engine.reconcile(time.time())
                    except (RuntimeError, OSError, ValueError) as exc:
                        emit({"type": "reconciliation_failed", "error": str(exc)})
                        with store.transaction():
                            store.health("reconciliation_error", str(exc))
                    last_reconcile = monotonic
                if not processed:
                    stop.wait(config.poll_seconds)
        except Exception as exc:
            if store:
                with store.transaction():
                    store.health("monitor", {"state": "error", "error": str(exc), "at": time.time()})
            raise
        else:
            if store:
                with store.transaction():
                    store.health("monitor", {"state": "stopped", "mode": "enforce" if enforce else "dry-run", "at": time.time()})
            emit({"type": "monitor_stopped", "detail": "Temporary firewall entries retain their native expiry."})
        finally:
            if reader:
                reader.close()
            if store:
                store.close()
            for signum, handler in old_handlers.items():
                signal.signal(signum, handler)


def administer(args, config):
    if not Path(config.database).is_file():
        raise ValueError("No state database yet. Run monitor, or configure a saved replay database.")
    store = Store(config.database)
    try:
        if args.command == "status":
            emit(store.status())
        elif args.command == "bans":
            emit({"bans": store.bans(), "as_of": time.time(), "note": "Stored records; past expiries are not current protection."})
        elif args.command == "events":
            if not 1 <= args.limit <= 10000:
                raise ValueError("limit must be between 1 and 10000")
            emit({"events": store.events(args.limit)})
        elif args.command == "export":
            target = Path(args.path)
            # One SQLite read snapshot makes all exported tables mutually consistent.
            with store.transaction():
                document = {"schema_version": 1, "exported_at": time.time(), "status": store.status(), "events": [dict(r) for r in store.conn.execute("SELECT * FROM events ORDER BY timestamp")], "actions": [dict(r) for r in store.conn.execute("SELECT * FROM actions ORDER BY id")]}
            with target.open("x", encoding="utf-8") as output:
                json.dump(document, output, indent=2)
                output.write("\n")
            emit({"exported": str(target.resolve())})
        elif args.command == "unban":
            from .firewall import NftFirewall, canonical_ip
            ip = canonical_ip(args.ip)
            modes = {row["mode"] for row in store.bans() if row["ip"] == ip and row["state"] in ("pending", "active", "releasing")}
            if not modes:
                raise ValueError("No managed active or pending ban for this IP")
            lock = RunLock(config.database)
            dispatch = True
            try:
                lock.acquire()
            except AlreadyRunning:
                dispatch = False
            try:
                for mode in modes:
                    engine = Engine(config, store, enforce=mode == "enforce", firewall=NftFirewall(config.helper_path) if mode == "enforce" else None, emit=emit)
                    engine.unban(ip, time.time(), dispatch=dispatch)
                unfinished = store.conn.execute("SELECT COUNT(*) FROM actions WHERE ip=? AND operation='unban' AND status IN ('pending','failed')", (ip,)).fetchone()[0]
                emit({"ip": ip, "unban": "queued" if unfinished else "complete", "note": "Queued operations are processed by a monitor in the matching mode."})
                if dispatch and unfinished:
                    return 1
            finally:
                lock.close()
    finally:
        store.close()
    return 0


def main(argv=None):
    os.umask(0o077)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    if argv is None and len(sys.argv) == 1 and sys.stdin.isatty() and sys.stdout.isatty():
        argv = ["ui"]
    args = arguments().parse_args(argv)
    try:
        if args.command == "ui":
            from .terminal import console
            console(args.config)
            return 0
        if args.command == "setup":
            from .terminal import setup
            setup(args.path)
            return 0
        if args.command == "dashboard":
            from .terminal import dashboard
            dashboard(args.config, once=args.once)
            return 0
        config = load_config(args.config)
        if args.command == "init-config":
            with Path(args.path).open("x", encoding="utf-8") as output:
                output.write(DEFAULT_CONFIG)
            emit({"created": str(Path(args.path).resolve()), "default_mode": "dry-run"})
        elif args.command == "init-lab":
            from .lab import create_lab
            emit(create_lab(args.directory))
        elif args.command == "demo":
            demo(config)
        elif args.command == "replay":
            reference = _reference(args.reference_time)
            path = Path(args.log).resolve()
            if args.output_db:
                target = Path(args.output_db).resolve()
                if target == Path(config.database).resolve():
                    raise ValueError("Replay cannot write to the configured operational database")
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                os.close(descriptor)
                directory = None
            else:
                directory = tempfile.TemporaryDirectory(prefix="ssh-guard-replay-")
                target = Path(directory.name) / "replay.sqlite3"
            store = Store(str(target))
            try:
                with path.open(encoding="utf-8", errors="replace") as lines:
                    replay_lines(lines, config, store, reference=reference, source=str(path))
                if args.output_db:
                    emit({"saved_replay_database": str(target)})
            finally:
                store.close()
                if directory:
                    directory.cleanup()
        elif args.command == "check":
            check(config)
        elif args.command == "monitor":
            monitor(config, args.enforce)
        else:
            return administer(args, config)
    except (OSError, ValueError, RuntimeError, EOFError, sqlite3.Error, subprocess.SubprocessError) as exc:
        emit({"type": "error", "error": str(exc)})
        return 1
    except KeyboardInterrupt:
        return 130
    return 0
