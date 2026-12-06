# Architecture and recovery

This release protects one Linux host with a configurable per-source SSH authentication-failure rule. Demo and replay run without Linux privileges or a firewall.

## Data flow

```mermaid
flowchart TD
    A["Log file or journal"] --> B["Reader and checkpoint"]
    B --> C["Canonical SSH event parser"]
    C --> D["SQLite event and decision state"]
    D --> E{"Threshold crossed?"}
    E -->|No| F["Continue monitoring"]
    E -->|Yes| G{"Allowed source?"}
    G -->|Yes| H["Audit exception"]
    G -->|No| I{"Enforcement enabled?"}
    I -->|No| J["Record simulated action"]
    I -->|Yes| K["Restricted firewall helper"]
    K --> L["Temporary nftables set entry"]
```

Only one source should be selected for a host. Reading the journal and its exported authentication file together can count the same login attempt twice.

## Event model and interpretation

An event has a source-specific ID, UTC timestamp, host, normalized numeric IP address, username, and outcome (`failure` or `success`). The reader's stable event ID supports retrying a record without adding a second failure.

The parser accepts supported canonical OpenSSH outcomes. An invalid-user preamble, a PAM message, a disconnect, or a successful login does not increment the failure count. This avoids the common mistake of counting several messages from one failed login as several failures. Password and public-key failures can each represent separate authentication attempts within a single connection.

An incoming failure is evaluated against other qualifying failures from the same source in the configured sliding time window. Events that have left the window no longer contribute. The threshold is an operational tuning value, not a statistical proof of an attack.

For journal records, the parser checks SSH source metadata as well as the message. Traditional text logs rely on the integrity of their source file and logging pipeline. Protect those inputs: an attacker able to forge trusted log entries can influence a log-based detector. Usernames are data and never become executable command text.

## Time

Internally, timestamps are UTC Unix seconds. RFC 3339 timestamps carry their own offsets. Traditional syslog timestamps use the configured timezone and a year inferred relative to the reference time. Replay's `--reference-time` makes historical year inference explicit; include an offset such as `2026-11-29T10:00:00+00:00`.

Live enforcement rejects stale historical activity and timestamps too far in the future according to the configured limits. Replay evaluates the supplied sequence against event time and rejects a backwards timestamp. Keep timestamp assumptions with evaluation results. UTC is supported without external timezone data; named IANA zones need the system timezone database or optional `tzdata` package.

## Persistent state

The SQLite database holds these logical records:

| Record | Purpose |
| --- | --- |
| Events | Authentication evidence and deduplication. |
| Source checkpoints | Where successfully processed input can resume. |
| Ban state | Source, reason, mode, lifecycle status, and absolute expiry. |
| Action history | Intended action, attempted execution, and success or failure. |

Processing must keep an event's recorded decision and its input checkpoint consistent. The operating-system firewall is outside SQLite's transaction boundary. A pending action therefore needs reconciliation after a crash; storing a pending decision is not equivalent to successfully installing a rule.

Firewall operations are designed to be repeatable. On recovery, use the original expiry rather than starting a completely new ban duration. A failed operation remains visible as a failure. Limits and retention settings bound state growth; evaluate these limits against the log volume expected in your lab.

A manual unblock enters a releasing state while its action is outstanding. When a monitor owns the database's run lock, the CLI queues the action for execution by a monitor in the matching mode. A dry-run monitor must not dispatch an enforcement action. Without a running monitor, the administrative command attempts the operation itself. Queued, failed, completed, and expired operations are distinct outcomes.

Status commands describe persisted state. They do not establish that a stored process ID is still alive or that an old recorded ban remains effective. Check heartbeat age, errors, absolute expiry, and the actual firewall when verifying protection.

## Input recovery and its limits

- A saved file checkpoint identifies the file and read position. A journal checkpoint uses its opaque cursor. Before the first record, startup saves the initial file position or journal start timestamp, so restarting a quiet monitor does not skip events written during downtime.
- A running file reader can drain the renamed old file before switching to its replacement.
- Incomplete final lines wait for completion during live polling.
- Truncation must reset the appropriate read state; a new file generation must not collide with old event IDs.
- During downtime, old rotated files may be moved away, compressed, or deleted. A checkpoint cannot recover unavailable bytes.
- Copy-and-truncate rotation can lose bytes written between the copy and truncate steps. A rapid truncate-and-regrow can also be indistinguishable from ordinary appends in some situations. Prefer rename-based rotation or journal ingestion for a lab intended to study reliable recovery.
- Journal vacuuming, rate limiting, retention, and a nonpersistent journal can remove evidence. The detector cannot restore records discarded upstream.

Do not describe this system as providing universal exactly-once delivery or lossless log collection.

## Privilege boundary

The main process reads logs, parses untrusted text, maintains SQLite, and decides policy without unrestricted root privileges. Enforcement calls a dedicated helper with no command-line arguments and one bounded JSON request on standard input.

The installed helper and its Python environment must be root-owned and non-writable by the service account. Its independent policy comes from a fixed root-owned configuration path. It validates the requested operation, address, duration, allowed ports, and management exemptions. The sudoers entry permits that helper only; it must not permit arbitrary `python`, shells, or `nft` commands.

The helper owns only the `inet ssh_guard` table. IPv4 and IPv6 addresses live in separate timeout sets. The input rules match configured SSH TCP ports and new connections. **Existing connections remain intact**, including existing SSH connections that may still attempt authentication. That behavior limits lockout impact but is not an assertion that all authentication activity stops immediately.

Native set expiry continues if the daemon crashes. A host reboot discards ordinary runtime firewall state, so the daemon must reconcile still-valid stored decisions after startup. An allowlist change must take precedence over restoring an old ban.

## Scope boundaries

The current detector has no shared reputation service, global multi-host view, account lockout action, password-content visibility, or automatic SSH configuration changes. Local history is evidence of observed behavior, not authoritative IP reputation. A success after failures can be inspected in the history; it does not by itself establish compromise.

The project does not claim that local audit records meet a particular compliance standard or resist a root-level attacker.

## References

- [systemd journal fields](https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html)
- [journalctl cursors and source selection](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html)
- [nftables manual](https://netfilter.org/projects/nftables/manpage.html)
- [nftables timeouts](https://wiki.nftables.org/wiki-nftables/index.php/Element_timeouts)
- [Fail2Ban's limitations and threat model](https://github.com/fail2ban/fail2ban/blob/master/man/fail2ban.1)
