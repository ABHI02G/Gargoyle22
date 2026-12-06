# Linux lab deployment

Use a disposable Linux VM for the first deployment. The examples target a systemd-based Ubuntu/Debian environment with Python 3.11 or later, OpenSSH, and `/usr/sbin/nft`. Adapt package names and the SSH service unit to the exact distribution you test.

The detector does not configure SSH, expose a server to the internet, or install itself automatically. Keep VM console access available while learning the firewall behavior.

## 1. Check the host

Verify the Python version and identify the actual SSH log source:

```bash
python3 --version
sudo journalctl -u ssh.service -n 10 --no-pager
sudo /usr/sbin/nft list ruleset
```

If the service is named `sshd.service`, use that name instead. A traditional authentication file is optional when using the journal. Do not assume `/var/log/auth.log` exists just because the distribution is Ubuntu.

Install the distribution's OpenSSH server, nftables, Python, and Python virtual-environment packages if they are missing. Preserve existing firewall rules and record the starting ruleset before enabling enforcement.

## 2. Create a protected installation

From the extracted project directory:

```bash
sudo install -d -o root -g root -m 0755 /opt/ssh-brute-force-detector/src
sudo cp -R ssh_brute_force_detector pyproject.toml README.md /opt/ssh-brute-force-detector/src/
sudo chown -R root:root /opt/ssh-brute-force-detector
sudo chmod -R go-w /opt/ssh-brute-force-detector
sudo python3 -m venv /opt/ssh-brute-force-detector/.venv
sudo /opt/ssh-brute-force-detector/.venv/bin/python -m pip install /opt/ssh-brute-force-detector/src
```

The build uses setuptools; provision it through the package build process or your approved offline package source. This is an installed copy, not an editable development installation. All code, console entry points, and the virtual environment used by the privileged helper must remain root-owned and not writable by the service account or other ordinary users.

Create a dedicated account if one does not already exist:

```bash
sudo useradd --system --home-dir /var/lib/ssh-brute-force-detector --shell /usr/sbin/nologin sshguard
sudo install -d -o sshguard -g sshguard -m 0700 /var/lib/ssh-brute-force-detector
sudo install -d -o root -g root -m 0755 /etc/ssh-brute-force-detector
```

Give the account only the log-reading access required by your chosen source. On a typical systemd host, journal access can be granted by membership in `systemd-journal`:

```bash
sudo usermod -aG systemd-journal sshguard
```

Traditional files may require an appropriate read-only group or ACL instead. Do not make system authentication logs world-readable. Group membership changes take effect in a new process.

## 3. Configure monitoring and independent firewall policy

Copy the detector example:

```bash
sudo install -o root -g sshguard -m 0640 examples/config.toml /etc/ssh-brute-force-detector/config.toml
```

Edit `/etc/ssh-brute-force-detector/config.toml` with `sudoedit`. At minimum:

- Set `source`, the matching log path or `journal_unit`, and the log timezone.
- Use `database = "/var/lib/ssh-brute-force-detector/detector.sqlite3"`.
- Keep `from_start = false` for the first live trial.
- Add the real management address/CIDR to `detection.allowlist` while keeping loopback exemptions.
- Begin with a short lab ban duration such as 60 seconds and an understood threshold/window.

Copy the independent root policy:

```bash
sudo install -o root -g root -m 0600 deploy/firewall.toml.example /etc/ssh-brute-force-detector/firewall.toml
```

Edit this fixed path with `sudoedit`. Its format is:

```toml
ports = [22]
allowlist = ["127.0.0.0/8", "::1/128", "192.0.2.50/32"]
max_ban_seconds = 86400
```

**Replace `192.0.2.50/32` with your actual management address.** It is a documentation address, not a suitable administration exemption. Set `ports` to the actual SSH TCP ports. The helper requires an explicit non-loopback management exemption before accepting a ban. It independently rejects bans against exempt or protected addresses.

The helper configuration and its ancestor directories must be root-owned and not group/world writable. Do not replace the configuration with a symlink to a writable location. The detector's allowlist and helper's allowlist are separate on purpose: changing the application configuration must not remove root-controlled management protection.

## 4. Grant the narrow helper permission

Inspect `deploy/ssh-guard.sudoers`. It should grant the `sshguard` account permission to run only the installed helper, with **no command-line arguments**. Do not replace it with permission to run `python`, a shell, or unrestricted `nft`.

Validate and install it:

```bash
sudo visudo -cf deploy/ssh-guard.sudoers
sudo install -o root -g root -m 0440 deploy/ssh-guard.sudoers /etc/sudoers.d/ssh-guard
sudo visudo -cf /etc/sudoers
```

The `""` argument constraint in sudoers is significant: it restricts invocation to zero arguments. Requests pass through the helper's validated standard-input JSON protocol instead.

## 5. Test a dry run

```bash
sudo -u sshguard /opt/ssh-brute-force-detector/.venv/bin/ssh-guard --config /etc/ssh-brute-force-detector/config.toml check
sudo -u sshguard /opt/ssh-brute-force-detector/.venv/bin/ssh-guard --config /etc/ssh-brute-force-detector/config.toml monitor
```

Create a few controlled failed logins from your separate lab client and inspect the JSON output. Verify that the expected source address appears and that the management allowlist works. Stop with Ctrl+C.

The monitoring command does not change the firewall unless `--enforce` is supplied. Demo and replay always remain isolated from enforcement.

## 6. Run as a service

Inspect the supplied service file and install it:

```bash
sudo install -o root -g root -m 0644 deploy/ssh-guard.service /etc/systemd/system/ssh-guard.service
sudo systemctl daemon-reload
sudo systemctl enable --now ssh-guard.service
sudo journalctl -u ssh-guard.service -f
```

The example service starts in dry-run mode. SIGTERM and Ctrl+C request a graceful shutdown. Avoid running two monitoring processes against the same state database.

For enforcement, use `sudo systemctl edit ssh-guard.service` to replace the start command:

```ini
[Service]
ExecStart=
ExecStart=/opt/ssh-brute-force-detector/.venv/bin/ssh-guard --config /etc/ssh-brute-force-detector/config.toml monitor --enforce
```

Then restart the service and follow its logs:

```bash
sudo systemctl restart ssh-guard.service
sudo journalctl -u ssh-guard.service -f
```

The service must permit the specifically authorized sudo helper to elevate. Adding `NoNewPrivileges=true` prevents that architecture from working; do not add it without redesigning the privilege boundary.

## Firewall behavior and coexistence

The helper manages `inet ssh_guard`, with separate IPv4 and IPv6 timeout sets. Rules apply only to the configured SSH TCP ports and **new connections**. Existing sessions remain usable, including an existing unauthenticated connection. The helper does not flush unrelated firewall configuration.

Test integration with UFW, firewalld, nftables startup services, cloud filtering, and any other host policy actually in use. A firewall-manager reload may remove runtime entries. Runtime nftables state is not automatically persistent across reboot; the detector reconciles its valid stored state when it starts.

Native set timeouts allow a ban to expire while the monitor is stopped. Stopping the service does not instantly remove all existing bans. Do not delete the database and assume that the kernel rules disappeared.

## Administration and recovery

Run operational commands with the same configuration and account:

```bash
sudo -u sshguard /opt/ssh-brute-force-detector/.venv/bin/ssh-guard --config /etc/ssh-brute-force-detector/config.toml status
sudo -u sshguard /opt/ssh-brute-force-detector/.venv/bin/ssh-guard --config /etc/ssh-brute-force-detector/config.toml bans
sudo -u sshguard /opt/ssh-brute-force-detector/.venv/bin/ssh-guard --config /etc/ssh-brute-force-detector/config.toml unban 203.0.113.10
```

Replace the last address with the exact address to release. If an operation fails, inspect the returned error and the actual table rather than interpreting the requested action as completed.

If the monitor is running, `unban` queues the request and sets the stored ban to a releasing state. Wait for an applied action before concluding it is unblocked. The monitor must run in the matching mode: an enforcement unblock is not processed by a dry-run monitor. With no monitor running, the command attempts the action directly and reports a nonzero result if it remains unfinished.

`status` and `bans` report stored information. After an abrupt shutdown, a stored running state can be stale; historical or past-expiry entries do not establish current protection. Check the heartbeat, daemon logs, and actual nftables state as needed.

For emergency recovery from the VM console, stop monitoring, inspect `sudo nft list table inet ssh_guard`, and remove only the verified project-owned table if you need to release every project ban:

```bash
sudo systemctl stop ssh-guard.service
sudo nft list table inet ssh_guard
sudo nft delete table inet ssh_guard
```

Do not run `nft flush ruleset`. Fix the allowlist or policy and reconcile stored bans before enabling enforcement again, or a still-valid stored ban may be reapplied.

To remove the deployment, first disable the service and remove its remaining project-owned firewall entries. Then remove its unit, sudoers entry, installed application, configuration, and state according to your retention needs. Preserve any audit evidence you need before deleting the database.

## Operational limits

Keep the system clock synchronized. Restrict database access because addresses and usernames may identify people. Configure retention for the volume you observe. Treat parser errors, missing log input, state exhaustion, and failed enforcement as operational problems requiring attention.

Follow [TESTING.md](TESTING.md) for the manual integration checks. The distributed automatic tests do not exercise a real nftables kernel or certify this deployment for production.

## References

- [Ubuntu OpenSSH server documentation](https://ubuntu.com/server/docs/how-to/security/openssh-server/)
- [systemd journal access and filtering](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html)
- [nftables command reference](https://netfilter.org/projects/nftables/manpage.html)
