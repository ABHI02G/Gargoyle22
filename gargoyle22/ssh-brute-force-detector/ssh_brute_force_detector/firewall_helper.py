"""Root helper with a fixed nftables table and a root-owned policy.

This module is only safe when its entry point, Python interpreter, installed
package, site-packages and all ancestor directories are root-owned and not
writable by the monitoring account. Never grant sudo to a user-writable copy,
an editable installation, a general Python interpreter, or an nft command.

The JSON protocol deliberately has no paths, commands, ports, table names,
shell fragments, or configuration overrides supplied by the calling daemon.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import ipaddress
import json
import math
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import time
import tomllib

from .firewall import FirewallError, canonical_ip


POLICY_PATH = Path("/etc/ssh-brute-force-detector/firewall.toml")
NFT_PATH = Path("/usr/sbin/nft")
LOCK_PATH = Path("/run/ssh-guard-firewall.lock")
TABLE = "ssh_guard"
CHAIN = "input"
SET_NAMES = {4: "blocked_v4", 6: "blocked_v6"}
MARKER = "ssh-brute-force-detector:v1"
MAX_REQUEST = 4096
MAX_POLICY = 65536
SET_SIZE = 10000
LOOPBACK = (ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("::1/128"))


@dataclass(frozen=True)
class Policy:
    ports: tuple[int, ...]
    allowlist: tuple
    max_ban_seconds: int

    def permits_ban(self, ip: str) -> bool:
        address = ipaddress.ip_address(ip)
        return not (
            address.is_loopback or address.is_link_local or address.is_multicast
            or address.is_unspecified
            or any(address.version == net.version and address in net
                   for net in self.allowlist)
        )

    @property
    def has_management_allowlist(self) -> bool:
        return any(not any(net.version == loop.version and net.subnet_of(loop)
                           for loop in LOOPBACK) for net in self.allowlist)


def _secure_stat(info: os.stat_result, label: str, *, directory=False) -> None:
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    if not expected(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise FirewallError(f"{label} must be root-owned and not group/world writable")


def _secure_parents(path: Path) -> None:
    for parent in reversed(path.parents):
        _secure_stat(parent.lstat(), str(parent), directory=True)


def load_policy(path: Path = POLICY_PATH) -> Policy:
    """Open a fixed policy without following symlinks; reject unsafe ownership."""
    try:
        _secure_parents(path)
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(descriptor, "rb") as handle:
            _secure_stat(os.fstat(handle.fileno()), str(path))
            data = handle.read(MAX_POLICY + 1)
        if len(data) > MAX_POLICY:
            raise FirewallError("firewall policy is too large")
        raw = tomllib.loads(data.decode("utf-8"))
    except (OSError, UnicodeError, tomllib.TOMLDecodeError) as exc:
        raise FirewallError(f"cannot read trusted firewall policy: {exc}") from exc
    if set(raw) != {"ports", "allowlist", "max_ban_seconds"}:
        raise FirewallError("firewall policy must contain only ports, allowlist, max_ban_seconds")
    ports = raw["ports"]
    if (not isinstance(ports, list) or not 1 <= len(ports) <= 16
            or any(type(port) is not int or not 1 <= port <= 65535 for port in ports)
            or len(set(ports)) != len(ports)):
        raise FirewallError("ports must contain 1 to 16 unique TCP port integers")
    seconds = raw["max_ban_seconds"]
    if type(seconds) is not int or not 1 <= seconds <= 86400:
        raise FirewallError("max_ban_seconds must be an integer from 1 to 86400")
    allowed = raw["allowlist"]
    if not isinstance(allowed, list) or len(allowed) > 256:
        raise FirewallError("allowlist must be a list of at most 256 IP addresses or CIDRs")
    networks = list(LOOPBACK)
    for entry in allowed:
        if not isinstance(entry, str) or "%" in entry:
            raise FirewallError("allowlist entries must be numeric IP addresses or CIDRs")
        try:
            network = ipaddress.ip_network(entry, strict=True)
        except ValueError as exc:
            raise FirewallError(f"invalid allowlist entry: {entry!r}") from exc
        if network.prefixlen == 0:
            raise FirewallError("an allowlist covering the entire Internet is not permitted")
        if isinstance(network, ipaddress.IPv6Network) and network.network_address.ipv4_mapped:
            raise FirewallError("use IPv4 notation for IPv4-mapped management allowlist entries")
        networks.append(network)
    return Policy(tuple(sorted(ports)), tuple(networks), seconds)


def read_request(stream) -> dict:
    data = stream.read(MAX_REQUEST + 1)
    if len(data) > MAX_REQUEST:
        raise FirewallError("firewall request exceeds 4096 bytes")
    try:
        request = json.loads(data)
    except (ValueError, TypeError, UnicodeError) as exc:
        raise FirewallError("invalid JSON firewall request") from exc
    if not isinstance(request, dict):
        raise FirewallError("firewall request must be an object")
    operation = request.get("operation")
    fields = {
        "check": {"operation"}, "list": {"operation"},
        "ban": {"operation", "ip", "seconds"}, "unban": {"operation", "ip"},
    }
    if not isinstance(operation, str) or operation not in fields or set(request) != fields[operation]:
        raise FirewallError("unsupported operation or unexpected request fields")
    if "ip" in request:
        request["ip"] = canonical_ip(request["ip"])
    if operation == "ban" and (type(request["seconds"]) is not int
                               or not 1 <= request["seconds"] <= 86400):
        raise FirewallError("invalid ban duration")
    return request


def _nft(arguments: list[str], data: str | None = None) -> dict:
    try:
        result = subprocess.run(
            [str(NFT_PATH), "-j", "-n", *arguments], input=data, text=True,
            capture_output=True, check=False, timeout=5, cwd="/",
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise FirewallError(f"nft could not complete: {exc}") from exc
    if result.returncode:
        raise FirewallError(f"nft failed: {result.stderr.strip()[:1000]}")
    if not result.stdout.strip():
        return {}
    try:
        output = json.loads(result.stdout)
    except ValueError as exc:
        raise FirewallError("nft returned invalid JSON") from exc
    if not isinstance(output, dict) or not isinstance(output.get("nftables"), list):
        raise FirewallError("nft returned an invalid document")
    return output


def _rule(policy: Policy, version: int) -> dict:
    protocol = "ip" if version == 4 else "ip6"
    port_value = policy.ports[0] if len(policy.ports) == 1 else {"set": list(policy.ports)}
    return {
        "family": "inet", "table": TABLE, "chain": CHAIN,
        "comment": f"{MARKER}:ipv{version}",
        "expr": [
            {"match": {"op": "==", "left": {"payload": {"protocol": protocol, "field": "saddr"}},
                       "right": f"@{SET_NAMES[version]}"}},
            {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}},
                       "right": port_value}},
            {"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": "new"}},
            {"drop": None},
        ],
    }


def _setup_commands(policy: Policy) -> list[dict]:
    commands = [{"create": {"table": {"family": "inet", "name": TABLE}}}]
    for version, name in SET_NAMES.items():
        commands.append({"create": {"set": {
            "family": "inet", "table": TABLE, "name": name,
            "type": f"ipv{version}_addr", "flags": ["timeout"], "size": SET_SIZE,
        }}})
    commands.append({"create": {"chain": {
        "family": "inet", "table": TABLE, "name": CHAIN,
        "type": "filter", "hook": "input", "prio": -10, "policy": "accept",
    }}})
    commands.extend({"add": {"rule": _rule(policy, version)}} for version in (4, 6))
    return commands


def _table(policy: Policy) -> dict | None:
    tables = _nft(["list", "tables"])
    entries = tables.get("nftables", [])
    if not any(entry.get("table", {}).get("family") == "inet"
               and entry["table"].get("name") == TABLE for entry in entries):
        return None
    table = _nft(["list", "table", "inet", TABLE])
    validate_table(table, policy)
    return table


def validate_table(document: dict, policy: Policy) -> None:
    """Refuse a pre-existing table unless it matches this helper's schema."""
    expected_rules = {_rule(policy, version)["comment"]: _rule(policy, version)
                      for version in (4, 6)}
    sets, chains, tables, rules = {}, [], [], {}
    for item in document.get("nftables", []):
        if not isinstance(item, dict) or len(item) != 1:
            raise FirewallError("unexpected structure in detector table")
        kind, value = next(iter(item.items()))
        if kind == "metainfo":
            continue
        if not isinstance(value, dict):
            raise FirewallError("unexpected structure in detector table")
        if kind == "table":
            tables.append(value)
        elif kind == "chain":
            chains.append(value)
        elif kind == "set":
            if value.get("name") in sets:
                raise FirewallError("duplicate set in detector table")
            sets[value.get("name")] = value
        elif kind == "rule":
            if value.get("comment") in rules:
                raise FirewallError("duplicate rule in detector table")
            rules[value.get("comment")] = value
        else:
            raise FirewallError("foreign object found in detector table")
    if (len(tables) != 1 or tables[0].get("name") != TABLE
            or tables[0].get("family") != "inet" or tables[0].get("flags")):
        raise FirewallError("detector table has unexpected ownership or flags")
    chain_expected = _setup_commands(policy)[3]["create"]["chain"]
    if len(chains) != 1 or any(chains[0].get(key) != val for key, val in chain_expected.items()):
        raise FirewallError("detector chain is missing or changed")
    if set(sets) != set(SET_NAMES.values()):
        raise FirewallError("detector sets are missing or changed")
    for version, name in SET_NAMES.items():
        item = sets[name]
        if (item.get("family") != "inet" or item.get("table") != TABLE
                or item.get("type") != f"ipv{version}_addr"
                or item.get("flags") != ["timeout"] or item.get("size") != SET_SIZE):
            raise FirewallError("detector set configuration does not match this helper")
    if set(rules) != set(expected_rules):
        raise FirewallError("refusing a table without the detector's expected rule markers")
    for marker, expected in expected_rules.items():
        rule = rules[marker]
        version = 4 if marker.endswith(":ipv4") else 6
        if (any(rule.get(key) != value for key, value in expected.items() if key != "expr")
                or _normalized_expr(rule.get("expr"), version) != _normalized_expr(expected["expr"], version)):
            raise FirewallError("detector rules changed; restore the documented configuration")


def _normalized_expr(expressions, version: int) -> list:
    """Accept only known harmless nft JSON round-trip normalizations.

    nft releases differ in explicit protocol dependencies, singleton set
    representation and bitmask operators. Numeric conntrack NEW is 8. Only
    positive equality/membership tests are normalized; extra verdicts, broader
    masks, inverted comparisons, and unexpected dependencies still fail.
    """
    if not isinstance(expressions, list):
        raise FirewallError("invalid rule expression list")
    result = []
    for expression in expressions:
        if not isinstance(expression, dict) or set(expression) != {"match"}:
            result.append(expression)
            continue
        match = expression["match"]
        if not isinstance(match, dict) or set(match) != {"op", "left", "right"}:
            result.append(expression)
            continue
        op, left, right = match["op"], match["left"], match["right"]
        if op not in ("==", "in"):
            result.append(expression)
            continue
        if isinstance(right, dict) and set(right) == {"set"} and isinstance(right["set"], list):
            values = right["set"]
            if len(values) == 1:
                right = values[0]
            elif all(type(item) is int for item in values):
                right = {"set": sorted(values)}
        if left == {"meta": {"key": "l4proto"}} and right in ("tcp", 6):
            continue
        nfproto = ("ipv4", 2) if version == 4 else ("ipv6", 10)
        if left == {"meta": {"key": "nfproto"}} and right in nfproto:
            continue
        if left == {"ct": {"key": "state"}} and right in ("new", 8):
            right = "new"
        result.append({"match": {"op": "==", "left": left, "right": right}})
    return result


def parse_bans(document: dict) -> dict[str, int]:
    """Read libnftables JSON durations (seconds, unlike kernel netlink ms)."""
    bans = {}
    for entry in document.get("nftables", []):
        item = entry.get("set")
        if not item or item.get("name") not in SET_NAMES.values():
            continue
        elements = item.get("elem", [])
        if not isinstance(elements, list):
            elements = [elements]
        for element in elements:
            if not isinstance(element, dict) or not isinstance(element.get("elem"), dict):
                raise FirewallError("detector set contains an entry without an explicit expiry")
            value = element["elem"]
            ip = canonical_ip(value.get("val"))
            remaining = value.get("expires")
            if (isinstance(remaining, bool) or not isinstance(remaining, (int, float))
                    or not math.isfinite(remaining) or not 0 <= remaining <= 86400):
                raise FirewallError("detector set contains an invalid expiry")
            version = ipaddress.ip_address(ip).version
            if SET_NAMES[version] != item["name"]:
                raise FirewallError("address family does not match detector set")
            bans[ip] = math.ceil(remaining)
    return bans


def _element(operation: str, ip: str, seconds: int | None = None) -> dict:
    version = ipaddress.ip_address(ip).version
    value = ip if seconds is None else {"elem": {"val": ip, "timeout": seconds}}
    return {operation: {"element": {
        "family": "inet", "table": TABLE, "name": SET_NAMES[version], "elem": [value],
    }}}


def handle_request(request: dict, policy: Policy) -> dict:
    """Execute a previously validated request under the process-wide lock."""
    operation = request["operation"]
    ip = request.get("ip")
    if operation == "ban":
        if not policy.has_management_allowlist:
            raise FirewallError("configure a non-loopback management IP/CIDR before enabling bans")
        if not policy.permits_ban(ip):
            raise FirewallError("address is protected by the root-owned firewall policy")
        if request["seconds"] > policy.max_ban_seconds:
            raise FirewallError("duration exceeds the root-owned firewall policy")
    table = _table(policy)
    bans = parse_bans(table) if table else {}
    if operation == "check":
        return {"ok": True, "table_exists": table is not None,
                "management_allowlist_configured": policy.has_management_allowlist}
    if operation == "list":
        return {"ok": True, "bans": bans}
    if operation == "unban":
        if ip in bans:
            try:
                _nft(["-f", "-"], json.dumps({"nftables": [_element("delete", ip)]}))
            except FirewallError:
                # An element may have expired between reading and deleting it.
                current = _table(policy)
                if current and ip in parse_bans(current):
                    raise
        return {"ok": True}
    commands = []
    if table is None:
        commands.extend(_setup_commands(policy))
    elif ip in bans:
        # Repeating a ban is idempotent: it does not silently extend its expiry.
        return {"ok": True}
    commands.append(_element("add", ip, request["seconds"]))
    _nft(["-f", "-"], json.dumps({"nftables": commands}))
    # Successful command return alone is not sufficient evidence of an active ban.
    current = _table(policy)
    if current is None or ip not in parse_bans(current):
        raise FirewallError("nft did not confirm the requested ban")
    return {"ok": True}


@contextmanager
def _locked():
    import fcntl  # Linux-only helper; offline detector remains importable elsewhere.

    descriptor = os.open(LOCK_PATH, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        _secure_stat(os.fstat(descriptor), str(LOCK_PATH))
        deadline = time.monotonic() + 3
        while True:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise FirewallError("firewall helper is busy")
                time.sleep(0.05)
        yield
    finally:
        os.close(descriptor)


def _timeout(_signum, _frame):
    raise FirewallError("firewall helper deadline exceeded")


def main() -> int:
    try:
        if len(sys.argv) != 1:
            raise FirewallError("the firewall helper accepts no command-line arguments")
        if not hasattr(os, "geteuid") or os.geteuid() != 0:
            raise FirewallError("the firewall helper must run as root via its restricted sudo rule")
        signal.signal(signal.SIGALRM, _timeout)
        signal.alarm(15)
        os.umask(0o077)
        request = read_request(sys.stdin.buffer)
        policy = load_policy()
        binary = NFT_PATH.resolve(strict=True)
        _secure_parents(binary)
        _secure_stat(binary.stat(), str(binary))
        with _locked():
            response = handle_request(request, policy)
        print(json.dumps(response, sort_keys=True))
        return 0
    except (FirewallError, OSError) as exc:
        print(f"ssh-guard-firewall: {exc}", file=sys.stderr)
        return 1
    finally:
        if hasattr(signal, "SIGALRM"):
            signal.alarm(0)


if __name__ == "__main__":
    raise SystemExit(main())
