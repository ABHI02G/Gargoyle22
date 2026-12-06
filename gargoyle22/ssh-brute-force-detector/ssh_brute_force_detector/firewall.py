"""Unprivileged client for the narrowly scoped, privileged firewall helper.

No shell is involved. Installing the helper and its sudo rule is an explicit
administrator task; constructing this client never changes the firewall.
"""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
import subprocess


DEFAULT_HELPER = "/opt/ssh-brute-force-detector/.venv/bin/ssh-guard-firewall"


class FirewallError(RuntimeError):
    """A firewall operation was rejected, failed, or could not be verified."""


def canonical_ip(value: str) -> str:
    """Validate a numeric, unscoped address without resolving a hostname."""
    if not isinstance(value, str) or not value or len(value) > 45 or "%" in value:
        raise FirewallError("a numeric IPv4 or IPv6 address is required")
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise FirewallError("a numeric IPv4 or IPv6 address is required") from exc
    # An IPv4-mapped address is enforced using the underlying IPv4 address.
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return str(address)


class NftFirewall:
    """Use sudo solely to execute the installed helper with no arguments."""

    def __init__(self, helper_path: str = DEFAULT_HELPER):
        if not isinstance(helper_path, str) or not Path(helper_path).is_absolute():
            raise FirewallError("firewall helper path must be absolute")
        self.helper_path = helper_path

    def _request(self, request: dict) -> dict:
        try:
            result = subprocess.run(
                ["/usr/bin/sudo", "-n", "--", self.helper_path],
                input=json.dumps(request), text=True, capture_output=True,
                timeout=20, check=False, cwd="/",
                env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise FirewallError(f"firewall helper could not complete: {exc}") from exc
        if result.returncode:
            detail = result.stderr.strip()[:1000] or f"exit status {result.returncode}"
            raise FirewallError(f"firewall helper failed: {detail}")
        try:
            reply = json.loads(result.stdout)
        except (ValueError, TypeError) as exc:
            raise FirewallError("firewall helper returned invalid JSON") from exc
        if not isinstance(reply, dict) or reply.get("ok") is not True:
            raise FirewallError("firewall helper did not confirm success")
        return reply

    def ban(self, ip: str, seconds: int) -> None:
        ip = canonical_ip(ip)
        if type(seconds) is not int or not 1 <= seconds <= 86400:
            raise FirewallError("ban duration must be an integer from 1 to 86400 seconds")
        self._request({"operation": "ban", "ip": ip, "seconds": seconds})

    def unban(self, ip: str) -> None:
        self._request({"operation": "unban", "ip": canonical_ip(ip)})

    def list_bans(self) -> dict[str, int]:
        bans = self._request({"operation": "list"}).get("bans")
        if not isinstance(bans, dict):
            raise FirewallError("firewall helper returned an invalid ban list")
        result = {}
        for ip, remaining in bans.items():
            if type(remaining) is not int or not 0 <= remaining <= 86400:
                raise FirewallError("firewall helper returned an invalid expiry")
            canonical = canonical_ip(ip)
            if canonical != ip:
                raise FirewallError("firewall helper returned a noncanonical address")
            result[ip] = remaining
        return result

    def check(self) -> None:
        reply = self._request({"operation": "check"})
        if reply.get("management_allowlist_configured") is not True:
            raise FirewallError("configure a management IP/CIDR in the root-owned firewall policy")
