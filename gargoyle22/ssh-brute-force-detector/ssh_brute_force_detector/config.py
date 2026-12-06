"""Strict TOML configuration with paths relative to its containing directory."""

from dataclasses import dataclass, field
import ipaddress
import math
from pathlib import Path
import tomllib
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Config:
    source: str = "file"
    path: str = "/var/log/auth.log"
    journal_unit: str = "ssh.service"
    database: str = "./state/detector.sqlite3"
    timezone: str = "UTC"
    poll_seconds: float = 1.0
    from_start: bool = False
    threshold: int = 5
    window_seconds: int = 600
    ban_seconds: int = 600
    allowlist: tuple[str, ...] = ("127.0.0.0/8", "::1/128")
    retention_days: int = 7
    max_events: int = 100000
    max_bans: int = 10000
    max_future_skew_seconds: int = 30
    helper_path: str = "/opt/ssh-brute-force-detector/.venv/bin/ssh-guard-firewall"
    _networks: tuple = field(default=(), repr=False, compare=False)

    def __post_init__(self):
        if not isinstance(self.source, str) or self.source not in {"file", "journal"}:
            raise ConfigError("monitor.source must be 'file' or 'journal'")
        for name in ("path", "journal_unit", "database", "timezone", "helper_path"):
            if not isinstance(getattr(self, name), str) or not getattr(self, name).strip():
                raise ConfigError(f"{name} must be a nonempty string")
        if not self.journal_unit.endswith(".service") or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_@.-" for c in self.journal_unit):
            raise ConfigError("journal_unit must be a literal systemd service name")
        if type(self.from_start) is not bool:
            raise ConfigError("from_start must be a boolean")
        if type(self.poll_seconds) not in (int, float) or not math.isfinite(self.poll_seconds) or not 0.05 <= self.poll_seconds <= 60:
            raise ConfigError("poll_seconds must be between 0.05 and 60")
        bounds = {"threshold": (1, 100000), "window_seconds": (1, 86400), "ban_seconds": (1, 86400), "retention_days": (1, 3650), "max_events": (10, 10000000), "max_bans": (1, 100000), "max_future_skew_seconds": (0, 300)}
        for name, (minimum, maximum) in bounds.items():
            value = getattr(self, name)
            if type(value) is not int or not minimum <= value <= maximum:
                raise ConfigError(f"{name} must be an integer between {minimum} and {maximum}")
        if self.max_events < self.threshold:
            raise ConfigError("max_events must be at least threshold")
        if not isinstance(self.allowlist, (tuple, list)) or any(not isinstance(x, str) for x in self.allowlist):
            raise ConfigError("allowlist must be a list of IP addresses or CIDR networks")
        try:
            networks = tuple(ipaddress.ip_network(x, strict=False) for x in self.allowlist)
            if self.timezone != "UTC":
                ZoneInfo(self.timezone)
        except (ValueError, ZoneInfoNotFoundError) as exc:
            raise ConfigError(str(exc)) from exc
        if not Path(self.helper_path).is_absolute():
            raise ConfigError("helper_path must be an absolute path")
        object.__setattr__(self, "allowlist", tuple(self.allowlist))
        object.__setattr__(self, "_networks", networks)

    def allows(self, ip: str) -> bool:
        address = ipaddress.ip_address(ip)
        return address.is_loopback or any(address in network for network in self._networks)


def load_config(path: str | Path | None = None) -> Config:
    if path is None:
        return Config()
    path = Path(path).expanduser().resolve()
    try:
        with path.open("rb") as stream:
            document = tomllib.load(stream)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"Cannot read configuration: {exc}") from exc
    groups = {
        "monitor": {"source", "path", "journal_unit", "database", "timezone", "poll_seconds", "from_start"},
        "detection": {"threshold", "window_seconds", "ban_seconds", "allowlist", "retention_days", "max_events", "max_bans", "max_future_skew_seconds"},
        "firewall": {"helper_path"},
    }
    values = {}
    for group, content in document.items():
        if group not in groups or not isinstance(content, dict):
            raise ConfigError(f"Unknown or invalid configuration section: {group}")
        unknown = set(content) - groups[group]
        if unknown:
            raise ConfigError(f"Unknown setting in {group}: {', '.join(sorted(unknown))}")
        values.update(content)
    for key in ("path", "database"):
        value = values.get(key, getattr(Config(), key))
        if isinstance(value, str) and not Path(value).is_absolute():
            values[key] = str((path.parent / value).resolve())
    return Config(**values)


DEFAULT_CONFIG = '''# Relative paths are resolved against this file's directory.
[monitor]
source = "file" # or "journal"
path = "/var/log/auth.log"
journal_unit = "ssh.service"
database = "./state/detector.sqlite3"
timezone = "UTC"
poll_seconds = 1.0
from_start = false

[detection]
threshold = 5
window_seconds = 600
ban_seconds = 600
allowlist = ["127.0.0.0/8", "::1/128"]
retention_days = 7
max_events = 100000
max_bans = 10000
max_future_skew_seconds = 30

[firewall]
helper_path = "/opt/ssh-brute-force-detector/.venv/bin/ssh-guard-firewall"
'''
