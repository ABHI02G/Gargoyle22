"""Parse canonical OpenSSH authentication outcomes, never generic PAM failures.

File input must come from a trusted system log. Journal input uses journal-owned
process metadata, not the client-controlled SYSLOG_IDENTIFIER. This parser does
not establish integrity against a privileged local attacker. BSD syslog has no
year or UTC offset; its year is chosen nearest to ``now`` in the configured zone.
Replay old BSD logs with an explicit reference date.
"""

from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timezone as dt_timezone, tzinfo
from pathlib import PurePosixPath
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .models import Event


class ParseError(ValueError):
    """A candidate SSH authentication record could not be parsed safely."""


_DAEMONS = {"sshd", "sshd-session", "sshd-auth"}
_MONTHS = {month: index for index, month in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1
)}
_PREFIX = re.compile(
    r"^(?:<\d{1,3}>)?"
    r"(?P<timestamp>(?:\d{4}-\d{2}-\d{2}T\S+)|(?:[A-Za-z]{3} +\d{1,2} +\d{2}:\d{2}:\d{2})) "
    r"(?P<host>[^\s\x00]{1,255}) "
    r"(?P<daemon>sshd(?:-session|-auth)?)(?:\[\d+\])?: ?(?P<message>.*)$"
)
_ISO = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$")
_CANDIDATE = re.compile(r"^(?:Failed|Accepted) (?:password|publickey)(?: |$)")
_AUTH = re.compile(
    r"^(?P<status>Failed|Accepted) (?P<method>password|publickey) for "
    r"(?P<invalid>invalid user )?(?P<username>[^\s\x00]{1,256}) "
    r"from (?P<ip>[^\s\x00]{1,128}) port (?P<port>\d{1,5}) ssh2"
    r"(?P<keyinfo>: [^\r\n\x00]{1,2048})?$"
)
_UNIT = re.compile(r"^sshd?(?:@[^/\s]+)?\.service$")


def _object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ParseError("duplicate journal JSON field")
        result[key] = value
    return result


def _journal_is_ssh(record: dict) -> bool:
    comm = record.get("_COMM")
    exe = record.get("_EXE")
    unit = record.get("_SYSTEMD_UNIT")
    # Trusted field names are useful only for records read from the actual
    # journal. A user-supplied JSON file is not an authenticated journal source.
    if comm is not None and (not isinstance(comm, str) or comm not in _DAEMONS):
        return False
    if exe is not None:
        if not isinstance(exe, str):
            return False
        path = PurePosixPath(exe)
        if path.name in _DAEMONS and str(path.parent) in {
            "/usr/sbin", "/usr/lib/openssh", "/usr/libexec/openssh", "/usr/libexec"
        }:
            return True
        return False
    return isinstance(comm, str) and comm in _DAEMONS and isinstance(unit, str) and bool(_UNIT.fullmatch(unit))


def _timestamp(text: str, now: datetime | None, zone: tzinfo) -> float:
    try:
        if text[:4].isdigit():
            if not _ISO.fullmatch(text):
                raise ValueError("expected RFC3339 timestamp with UTC offset")
            if not text.endswith("Z") and (int(text[-5:-3]) > 23 or int(text[-2:]) > 59):
                raise ValueError("invalid RFC3339 UTC offset")
            return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
        reference = now or datetime.now(zone)
        if reference.tzinfo is None:
            reference = reference.replace(tzinfo=zone)
        reference = reference.astimezone(zone)
        month, day, clock = text.split()
        hour, minute, second = map(int, clock.split(":"))
        candidates = []
        for year in (reference.year - 1, reference.year, reference.year + 1):
            try:
                candidates.append(datetime(year, _MONTHS[month], int(day), hour, minute, second, tzinfo=zone))
            except ValueError:
                continue
        if not candidates:
            raise ValueError("invalid syslog calendar date")
        return min(candidates, key=lambda value: abs(value.timestamp() - reference.timestamp())).timestamp()
    except (KeyError, ValueError, OverflowError, OSError) as exc:
        raise ParseError("invalid SSH event timestamp") from exc


def _outcome(message: str) -> tuple[str, str, str] | None:
    if not _CANDIDATE.match(message):
        return None
    match = _AUTH.fullmatch(message)
    if match is None:
        raise ParseError("malformed or unsupported SSH authentication outcome")
    if match["invalid"] and match["status"] != "Failed":
        raise ParseError("accepted outcome cannot refer to an invalid user")
    if match["keyinfo"] and match["method"] != "publickey":
        raise ParseError("unexpected password outcome suffix")
    if not 1 <= int(match["port"]) <= 65535:
        raise ParseError("invalid source port")
    try:
        if "%" in match["ip"]:
            raise ValueError("scoped addresses are not firewall source addresses")
        address = ipaddress.ip_address(match["ip"])
        # Normalize mapped IPv4 addresses so IPv4 and mapped forms share state.
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
    except ValueError as exc:
        raise ParseError("invalid source IP address") from exc
    return str(address), match["username"], "failure" if match["status"] == "Failed" else "success"


def parse_line(text: str, event_id: str, *, now: datetime | None = None, timezone: str = "UTC") -> Event | None:
    """Return one authentication outcome or ``None`` for unrelated messages.

    Standalone ``Invalid user`` and PAM messages are intentionally ignored: they
    often describe the same attempt as a canonical ``Failed password`` record.
    Whitespace-containing usernames are rejected as unsupported rather than
    risking ambiguous source-address extraction. Input records are size bounded.
    """
    if not isinstance(text, str):
        raise ParseError("log record must be text")
    if len(text) > 65536:
        raise ParseError("log record exceeds 64 KiB")
    text = text.rstrip("\r\n")
    if not text:
        return None
    if any(char in text for char in ("\x00", "\r", "\n")):
        raise ParseError("embedded control character in log record")
    try:
        zone = dt_timezone.utc if timezone == "UTC" else ZoneInfo(timezone)
    except (ZoneInfoNotFoundError, ValueError, TypeError) as exc:
        raise ParseError("unknown configured log timezone") from exc

    if text.startswith("{"):
        try:
            record = json.loads(text, object_pairs_hook=_object)
        except (ValueError, TypeError, RecursionError) as exc:
            raise ParseError("invalid journal JSON") from exc
        if not isinstance(record, dict) or not _journal_is_ssh(record):
            return None
        message = record.get("MESSAGE")
        if not isinstance(message, str):
            raise ParseError("journal MESSAGE must be a string")
        outcome = _outcome(message)
        if outcome is None:
            return None
        stamp = record.get("__REALTIME_TIMESTAMP")
        if not isinstance(stamp, (str, int)) or isinstance(stamp, bool) or not re.fullmatch(r"\d{1,20}", str(stamp)):
            raise ParseError("journal timestamp must be Unix microseconds")
        timestamp = int(stamp) / 1_000_000
        try:
            datetime.fromtimestamp(timestamp, tz=dt_timezone.utc)
        except (ValueError, OverflowError, OSError) as exc:
            raise ParseError("journal timestamp is out of range") from exc
        host = record.get("_HOSTNAME", "unknown")
        if not isinstance(host, str) or not host or len(host) > 255 or any(char.isspace() or ord(char) < 32 for char in host):
            raise ParseError("invalid journal hostname")
    else:
        match = _PREFIX.fullmatch(text)
        if match is None:
            return None
        outcome = _outcome(match["message"])
        if outcome is None:
            return None
        timestamp = _timestamp(match["timestamp"], now, zone)
        host = match["host"]
    ip, username, result = outcome
    return Event(event_id=event_id, timestamp=timestamp, host=host, ip=ip, username=username, result=result)
