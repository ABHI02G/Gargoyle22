# Testing and evaluation

## Automated tests

From the project directory, with Python 3.11 or later:

```bash
python -m unittest discover -s tests -v
python -m ssh_brute_force_detector demo
python -m ssh_brute_force_detector replay examples/auth.log
```

Use `python3` if appropriate for your Linux system. No third-party test package is required. Firewall tests mock command execution: these commands must not install actual firewall rules. Automated validation was performed on Linux. Default-UTC demo and replay are designed to work on Windows with `py -3`, but Windows and its full test-suite behavior have not been verified.

The sample is deliberately small and synthetic. It contains five canonical failures from each of `203.0.113.10` and `2001:db8::10`; both should qualify at the default threshold. One related invalid-user message must not add a failure. `198.51.100.20` has one failure and one success; loopback has five failures but is allowlisted.

For a replay database that survives the command:

```bash
python -m ssh_brute_force_detector replay examples/auth.log --output-db replay.sqlite3
```

Choose a fresh path each time. Refusing to reuse an existing database prevents an offline experiment from accidentally modifying operational history.

## Core acceptance scenarios

| Scenario | Expected behavior |
| --- | --- |
| Four failures with threshold five | No ban. |
| Fifth unique failure inside the window | One intended ban with an explanatory reason. |
| Earlier failures leave the window | They no longer contribute. |
| Same source record is replayed | No duplicate event or additional failure. |
| Invalid-user preamble and canonical failure | Count only the canonical failure. |
| Successful login | Store evidence without incrementing failures. |
| Allowlisted source crosses threshold | Record activity; do not block. |
| IPv4 or IPv6 source | Normalize and handle the correct address family. |
| Invalid address or malicious text | Reject or ignore safely; never execute it. |
| Stale or future live timestamp | Do not create an inappropriate current ban. |
| Partial log line | Wait for completion instead of committing a partial event. |
| File rotation and restart | Resume according to the supported checkpoint behavior. |
| Helper failure | Record failed enforcement, not successful blocking. |
| Repeated action or restart reconciliation | No duplicate firewall entries; retain original expiry. |
| Expiry or manual unblock | Remove only the relevant detector-owned entry. |
| Unblock queued during live monitoring | Report queued status until the matching-mode monitor completes the action. |
| Invalid configuration | Fail clearly before live processing. |

Read the test names and assertions for the precise cases covered by this version. Unimplemented scenarios must remain visible as manual checks or future work rather than being reported as passed.

## Linux VM integration checks

These checks need a disposable Linux VM, actual nftables, a client on a separate address, and console access. They are **not performed by the normal test suite**.

1. Install using [DEPLOYMENT.md](DEPLOYMENT.md), choose the real log source, and run dry-run monitoring.
2. Use a dedicated lab account and ordinary SSH login attempts to produce a small, controlled number of failures. Verify their timestamps and source address in the real log.
3. Confirm that the configured threshold causes one simulated action and that a below-threshold sequence does not.
4. Configure explicit management exemptions in both policies. Enable enforcement only after dry-run results are understood.
5. Repeat the scenario from the non-management test client. Verify that a **new** SSH connection is blocked while unrelated traffic and the management connection remain available.
6. Inspect `sudo nft list table inet ssh_guard` and compare actual entries with the detector's stored state. An exit status from a command alone is not an end-to-end connectivity test.
7. Verify automatic expiry, manual unblock, and IPv6 behavior where the lab has IPv6 connectivity.
8. Restart the daemon during an active ban, and later restart the VM. Confirm the documented recovery behavior and original expiry.
9. Test rotation, lost read permission, helper rejection, and an unavailable log source. Confirm failures are visible.
10. Test coexistence with the machine's firewall manager in a snapshot. A reload by another manager may remove or alter runtime state; verify that reconciliation handles the supported configuration.

Keep Fail2Ban or another automatic SSH blocker disabled in the test VM while measuring this detector. Otherwise their effects can confound your results. Use separate snapshots or runs for a baseline comparison.

## Measure outcomes honestly

Label a dataset before computing accuracy. Define the evaluation unit clearly: an individual event, source/time window, or attack episode. Do not mix units between numerator and denominator.

| Metric | Definition |
| --- | --- |
| Precision | Correct suspicious classifications / all suspicious classifications. |
| Recall | Detected labeled suspicious episodes / all labeled suspicious episodes. |
| False-positive rate | Incorrect suspicious classifications / all labeled benign evaluation units. |
| Detection latency | Decision time minus the threshold-crossing event time. |
| Enforcement latency | Verified rule/connection effect time minus decision time. |
| Resource use | CPU, memory, and database growth at a stated event rate. |

Report threshold, window, ban duration, allowlists, dataset size, label policy, operating system, Python version, host resources, and log-source settings with each result. Distinguish parse failures and dropped input from correctly classified benign events. If a metric has a zero denominator, report it as undefined rather than perfect.

Use synthetic replay to establish correctness. Use controlled live logs to assess ingestion and firewall behavior. Neither establishes protection against every real-world attack. Do not claim a performance target was achieved until it has been measured.

For a comparison with [Fail2Ban](https://github.com/fail2ban/fail2ban), use the same logs, counting policy, threshold, window, and evaluation unit, then explain any unavoidable differences in parsing and actions.
