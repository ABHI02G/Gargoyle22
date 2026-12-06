"""Sliding-window detection and a durable, idempotent firewall action queue."""

import ipaddress
import math
import time
from .config import Config
from .models import Event
from .storage import Store


class Engine:
    def __init__(self, config: Config, store: Store, *, enforce=False, firewall=None, emit=None):
        if enforce and firewall is None:
            raise ValueError("Enforcement requires a firewall backend")
        self.config, self.store, self.firewall = config, store, firewall
        self.mode = "enforce" if enforce else "dry-run"
        self.emit = emit or (lambda message: None)

    def ingest(self, event: Event | None, *, now: float, source=None, checkpoint=None, parse_error=None):
        """Commit the event, detection and read position before executing external actions."""
        c, db = self.config, self.store
        notices = []
        with db.transaction():
            db.save_checkpoint(source, checkpoint)
            db.count("records_read")
            if parse_error is not None:
                db.count("parse_errors")
                notices.append({"type": "parse_error", "detail": str(parse_error)[:300]})
            elif event is None:
                db.count("ignored_records")
            else:
                ipaddress.ip_address(event.ip)
                if event.result not in ("failure", "success") or not math.isfinite(event.timestamp):
                    raise ValueError("Invalid normalized authentication event")
                disposition = "counted"
                if event.timestamp > now + c.max_future_skew_seconds:
                    disposition = "future"
                elif event.timestamp < now - c.window_seconds:
                    disposition = "stale"
                elif c.allows(event.ip):
                    disposition = "allowlisted"
                inserted = db.conn.execute("INSERT OR IGNORE INTO events VALUES(?,?,?,?,?,?,?)", (event.event_id, event.timestamp, event.host, event.ip, event.username, event.result, disposition)).rowcount
                if not inserted:
                    db.count("duplicate_events")
                else:
                    db.count("parsed_events")
                    db.count(disposition + "_events")
                    if disposition == "allowlisted":
                        notices.append({"type": "allowlisted", "ip": event.ip, "result": event.result})
                    elif disposition == "counted":
                        count = db.conn.execute("SELECT COUNT(*) FROM events WHERE ip=? AND result='failure' AND disposition='counted' AND timestamp>=? AND timestamp<=?", (event.ip, now - c.window_seconds, now + c.max_future_skew_seconds)).fetchone()[0]
                        if event.result == "success" and count >= c.threshold:
                            detail = f"Successful authentication after {count} recent failures; investigate, not proof of compromise"
                            db.audit("suspicious_success", detail, now, ip=event.ip, mode=self.mode)
                            notices.append({"type": "suspicious_success", "ip": event.ip, "detail": detail})
                        elif event.result == "failure" and count >= c.threshold:
                            existing = db.conn.execute("SELECT * FROM bans WHERE ip=? AND mode=?", (event.ip, self.mode)).fetchone()
                            if not existing or existing["expires_at"] <= now or existing["state"] in ("released", "expired"):
                                active = db.conn.execute("SELECT COUNT(*) FROM bans WHERE mode=? AND state IN ('pending','active') AND expires_at>?", (self.mode, now)).fetchone()[0]
                                if active >= c.max_bans:
                                    db.count("ban_capacity_rejections")
                                    notices.append({"type": "capacity_warning", "detail": "Maximum active bans reached", "ip": event.ip})
                                else:
                                    detail = f"{count} unique failures within {c.window_seconds}s; threshold={c.threshold}"
                                    expiry = now + c.ban_seconds
                                    # Supersede any unfinished actions for the prior generation.
                                    db.conn.execute("UPDATE actions SET status='superseded',completed_at=? WHERE ip=? AND mode=? AND status IN ('pending','failed')", (now, event.ip, self.mode))
                                    db.conn.execute("INSERT INTO bans VALUES(?,?,?,?,?,?,NULL) ON CONFLICT(ip,mode) DO UPDATE SET state='pending',created_at=excluded.created_at,expires_at=excluded.expires_at,reason=excluded.reason,last_error=NULL", (event.ip, self.mode, "pending", now, expiry, detail))
                                    db.audit("ban", detail, now, ip=event.ip, mode=self.mode, status="pending", expires_at=expiry)
                                    db.count("detections")
                                    notices.append({"type": "detection", "ip": event.ip, "count": count, "window_seconds": c.window_seconds, "reason": detail, "mode": self.mode})
            db.health("last_record_at", now)
        for message in notices:
            self.emit(message)

    def drain(self, now: float):
        db = self.store
        batch_now = now
        started = time.monotonic()
        pending = db.conn.execute("SELECT * FROM actions WHERE mode=? AND status IN ('pending','failed') AND retry_at<=? ORDER BY id LIMIT 100", (self.mode, now)).fetchall()
        for action in pending:
            elapsed = max(0, int(time.monotonic() - started))
            # Native timeouts have second resolution. Refresh the time between
            # helper calls and yield after slow operations so input stays live.
            if elapsed >= 2:
                break
            now = batch_now + elapsed
            # An administrator can cancel work while the monitor is running.
            action = db.conn.execute("SELECT * FROM actions WHERE id=? AND status IN ('pending','failed')", (action["id"],)).fetchone()
            if action is None:
                continue
            if action["operation"] == "ban" and action["expires_at"] <= now:
                with db.transaction():
                    db.conn.execute("UPDATE actions SET status='expired',completed_at=? WHERE id=?", (now, action["id"]))
                    db.conn.execute("UPDATE bans SET state='expired' WHERE ip=? AND mode=? AND expires_at<=?", (action["ip"], self.mode, now))
                continue
            try:
                if self.mode == "enforce":
                    if action["operation"] == "ban":
                        self.firewall.ban(action["ip"], max(1, math.ceil(action["expires_at"] - now)))
                    elif action["operation"] == "unban":
                        self.firewall.unban(action["ip"])
                    else:
                        raise ValueError("Unexpected queued operation")
            except (RuntimeError, OSError, ValueError) as exc:
                with db.transaction():
                    updated = db.conn.execute("UPDATE actions SET status='failed',attempts=attempts+1,error=?,retry_at=? WHERE id=? AND status IN ('pending','failed')", (str(exc)[:500], now + min(300, 2 ** min(action["attempts"] + 1, 8)), action["id"])).rowcount
                    if updated:
                        db.conn.execute("UPDATE bans SET last_error=? WHERE ip=? AND mode=?", (str(exc)[:500], action["ip"], self.mode))
                    db.count("enforcement_errors")
                self.emit({"type": "action_failed", "ip": action["ip"], "operation": action["operation"], "error": str(exc), "mode": self.mode})
            else:
                state = "active" if action["operation"] == "ban" else "released"
                with db.transaction():
                    updated = db.conn.execute("UPDATE actions SET status='done',completed_at=?,attempts=attempts+1,error=NULL WHERE id=? AND status IN ('pending','failed')", (now, action["id"])).rowcount
                    if updated:
                        db.conn.execute("UPDATE bans SET state=?,last_error=NULL WHERE ip=? AND mode=?", (state, action["ip"], self.mode))
                    db.count("simulated_actions" if self.mode == "dry-run" else "successful_actions")
                self.emit({"type": "action", "operation": action["operation"], "ip": action["ip"], "status": "simulated" if self.mode == "dry-run" else "applied", "expires_at": action["expires_at"], "mode": self.mode})

    def maintenance(self, now: float):
        with self.store.transaction():
            self.store.conn.execute("UPDATE bans SET state='expired' WHERE mode=? AND state IN ('pending','active') AND expires_at<=?", (self.mode, now))
            self.store.conn.execute("UPDATE actions SET status='expired',completed_at=? WHERE mode=? AND operation='ban' AND status IN ('pending','failed') AND expires_at<=?", (now, self.mode, now))
            overflow = self.store.prune(now, self.config.retention_days, self.config.max_events)
            self.store.health("last_maintenance_at", now)
        if overflow:
            self.emit({"type": "capacity_warning", "detail": "Event capacity exceeded; oldest events removed, detection history may be incomplete", "removed": overflow})
        self.drain(now)

    def reconcile(self, now: float):
        """Reapply absent, unexpired managed bans; delete orphan entries in our own table."""
        if self.mode != "enforce":
            return
        actual = self.firewall.list_bans()
        with self.store.transaction():
            desired = {row["ip"]: row for row in self.store.bans() if row["mode"] == "enforce" and row["state"] in ("pending", "active") and row["expires_at"] > now and not self.config.allows(row["ip"])}
            for ip in actual:
                if ip not in desired:
                    pending = self.store.conn.execute("SELECT 1 FROM actions WHERE ip=? AND mode='enforce' AND operation='unban' AND status IN ('pending','failed')", (ip,)).fetchone()
                    if not pending:
                        self.store.conn.execute("UPDATE actions SET status='superseded',completed_at=? WHERE ip=? AND mode='enforce' AND operation='ban' AND status IN ('pending','failed')", (now, ip))
                        self.store.audit("unban", "Startup reconciliation: orphan, expired or now allowlisted", now, ip=ip, mode=self.mode, status="pending")
            for ip, ban in desired.items():
                if ip not in actual:
                    pending = self.store.conn.execute("SELECT 1 FROM actions WHERE ip=? AND mode='enforce' AND operation='ban' AND status IN ('pending','failed')", (ip,)).fetchone()
                    if not pending:
                        self.store.audit("ban", "Startup reconciliation: restore unexpired ban", now, ip=ip, mode=self.mode, status="pending", expires_at=ban["expires_at"])
                        self.store.conn.execute("UPDATE bans SET state='pending' WHERE ip=? AND mode='enforce'", (ip,))
            # Prevent queued bans from a previous policy from defeating a new allowlist.
            for ban in self.store.bans():
                if ban["mode"] == "enforce" and self.config.allows(ban["ip"]):
                    self.store.conn.execute("UPDATE actions SET status='superseded',completed_at=? WHERE ip=? AND mode='enforce' AND operation='ban' AND status IN ('pending','failed')", (now, ban["ip"]))
                    removing = self.store.conn.execute("SELECT 1 FROM actions WHERE ip=? AND mode='enforce' AND operation='unban' AND status IN ('pending','failed')", (ban["ip"],)).fetchone()
                    self.store.conn.execute("UPDATE bans SET state=? WHERE ip=? AND mode='enforce'", ("releasing" if removing or ban["ip"] in actual else "released", ban["ip"]))
        self.maintenance(now)

    def unban(self, ip: str, now: float, *, dispatch=True):
        ip = str(ipaddress.ip_address(ip))
        with self.store.transaction():
            self.store.conn.execute("UPDATE actions SET status='superseded',completed_at=? WHERE ip=? AND mode=? AND status IN ('pending','failed')", (now, ip, self.mode))
            self.store.conn.execute("UPDATE bans SET state='releasing' WHERE ip=? AND mode=?", (ip, self.mode))
            self.store.audit("unban", "Manual unblock; prior failure history reset", now, ip=ip, mode=self.mode, status="pending")
            self.store.conn.execute("UPDATE events SET disposition='reset' WHERE ip=? AND disposition='counted' AND result='failure'", (ip,))
        if dispatch:
            self.drain(now)
