# Upgrade your working Gargoyle22 installation

This guide preserves your existing configuration, root firewall policy and SQLite
state. The updated interface uses the same detector engine and schema. All input is collected in the application; visible version labels are removed. Internal package version 0.5.0 remains for upgrades.
Existing deployments from 0.2.0 through 0.4.1 are compatible. Branding adds a `gargoyle22` command alias; existing commands, database schema, helper policy, service name, and installation paths are unchanged.

Your verified lab uses server 192.168.56.102, client 192.168.56.101, and Windows
management address 192.168.56.1. Confirm these still match before enforcement.

## Transfer and extract

On Windows PowerShell, in the folder containing the new download:

```powershell
scp .\gargoyle22.zip server@192.168.56.102:~
ssh server@192.168.56.102
```

On the server:

```bash
mkdir ~/gargoyle22-clean
unzip ~/gargoyle22.zip -d ~/gargoyle22-clean
cd ~/gargoyle22-clean/ssh-brute-force-detector
python3 -m unittest discover -s tests -q
```

Expected: 148 tests pass. Keep your previous release ZIP for rollback.

## Stop the old monitor, then back up

In the terminal running the foreground monitor, press Ctrl+C. If you installed the
systemd service, stop it with `sudo systemctl stop ssh-guard.service`. Stop any
other viewer or administrative process before backing up state.

```bash
sudo cp -a /etc/ssh-brute-force-detector /etc/ssh-brute-force-detector.backup-before-clean-ui
sudo cp -a /var/lib/ssh-brute-force-detector /var/lib/ssh-brute-force-detector.backup-before-clean-ui
```

Use fresh backup destination names if these already exist. Bans already installed
in the kernel retain their expiry while the monitor is stopped.

## Upgrade the root-owned installation

From the newly extracted project directory:

```bash
sudo install -o root -g root -m 0644 dist/ssh_brute_force_detector-0.5.0-py3-none-any.whl /opt/ssh-brute-force-detector/
sudo /opt/ssh-brute-force-detector/.venv/bin/python -m pip install --no-index --no-deps /opt/ssh-brute-force-detector/ssh_brute_force_detector-0.5.0-py3-none-any.whl
sudo /opt/ssh-brute-force-detector/.venv/bin/ssh-guard --version
```

Expected version: 0.5.0. Do not use an editable installation for the privileged helper.
Do not copy example policies over your real allowlists. Your current config and
firewall.toml remain unchanged by this wheel install.

## Open the console

```bash
sudo -u sshguard /opt/ssh-brute-force-detector/.venv/bin/ssh-guard ui
```

The deployed config is selected automatically. Choose 5 to check it. Choose 4 and
submit the ENFORCE confirmation form to run the detector with the dashboard. Use 0 for Overview and 1/2/3/4 inside the dashboard
to switch tabs, / to filter, and Q to return to the menu and stop its child monitor.
Repeat your separate-client timeout/expiry test after upgrade. This verifies the
new installation in your actual VM; local unit tests cannot establish network blocking.

## Optional: keep monitoring after closing the UI

Stop the foreground monitor first. From the project folder, install the supplied unit:

```bash
sudo install -o root -g root -m 0644 deploy/ssh-guard.service /etc/systemd/system/ssh-guard.service
sudo mkdir -p /etc/systemd/system/ssh-guard.service.d
sudo nano /etc/systemd/system/ssh-guard.service.d/enforce.conf
```

Paste:

```ini
[Service]
ExecStart=
ExecStart=/opt/ssh-brute-force-detector/.venv/bin/ssh-guard --config /etc/ssh-brute-force-detector/config.toml monitor --enforce
```

Then:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now ssh-guard.service
sudo systemctl status ssh-guard.service --no-pager
sudo journalctl -u ssh-guard.service -n 20 --no-pager
```

Check `active (running)` and the monitor's enforce startup message. Open the UI
and choose 2 (Attach dashboard). Q now closes only the viewer; the service continues.
The provided base service is dry-run unless this explicit override is installed.

## Rollback

Stop the new monitor/service. Install your retained previous wheel explicitly using the
same root-owned virtual environment. No schema changes are needed. Keep current
state unless recovery requires a backup; restoring an older state can reinstate
still-valid bans. After checking policy and version, restart monitoring.

## Form reminder

Use Tab or Enter to move through fields. Enter on the action button submits. Ctrl+U clears a field; Esc cancels. Validation errors retain entered values.
