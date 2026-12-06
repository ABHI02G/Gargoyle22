# Gargoyle22 interface

Gargoyle22 is a terminal application for Linux/macOS with curses. Connect to your
Linux server from Windows using SSH, then launch `gargoyle22` or `ssh-guard ui`.
From an extracted source directory, use `python3 -m ssh_brute_force_detector ui`.
Use a UTF-8 terminal at least 80 columns by 24 rows; 130 by 40 is comfortable.

The interface stays on one terminal screen. Setup, profile selection, errors,
confirmation, filters and audit exports are forms or dialogs within the app.
Version labels and decorative charts have been removed from the interface. The
package retains internal version metadata for reliable upgrades and support.

## Home

| Action | Purpose |
| --- | --- |
| 1 New profile | Configure source, log path/unit, database, threshold, window, ban duration and trusted management addresses. Creates a NEW file. |
| 2 Open dashboard | View stored activity or attach to an existing monitor. |
| 3 Start dry-run | Detect without changing firewall rules. |
| 4 Start protection | Type ENFORCE in a confirmation form to enable the configured firewall helper. |
| 5 Check profile | Display configuration and log access results in a dialog. |
| 6 Create demo | Generate synthetic logs in a new directory and select the demo profile. |
| 7 Open profile | Select and validate an existing configuration. |

Up/Down and Enter navigate the menu; number shortcuts activate immediately.
The deployed `/etc/ssh-brute-force-detector/config.toml` is selected automatically
if available; otherwise the app checks `config.local.toml`.

## Form controls

- Tab, Up and Down move between fields and the action button.
- Enter moves to the next field; Enter on the action button submits the form.
- Left/Right, Home/End, Backspace and Delete edit the selected field.
- Ctrl+U clears a field. Esc cancels without submitting.
- Invalid values display an error inside the form and retain your entries.
- Resizing below the minimum pauses input; enlarging restores the same values.

The profile wizard configures the detector. It does not grant sudo privileges,
install OS packages or change the independently protected firewall policy.
Follow DEPLOYMENT.md for that initial administrative setup.

## Dashboard

| Key | Action |
| --- | --- |
| 0 | Overview: recent login events and response actions. |
| 1 | Parsed authentication events. |
| 2 | Stored bans and remaining lifetime. |
| 3 | Audit actions and outcomes. |
| 4 | System details and captured monitor output. |
| Enter | Expand the selected row. |
| Up / Down | Scroll recent rows. |
| / | Open the filter form; submit an empty value to clear it. |
| Space | Pause/resume the view. Monitoring continues. |
| U | Enter an IP, then type UNBAN in the confirmation form. |
| E | Choose a NEW JSON audit file; default is beside the database. |
| H or ? | Open Help. |
| Q | Return home. |

The view refreshes every second. Recent tables load at most 200 rows; export
includes all retained audit events. The Events view shows supported parsed SSH
outcomes, not every raw journal line. Pausing the view freezes the displayed
snapshot; it does not stop the monitor or the firewall's timeout clock.

Status comes from stored state and heartbeat age. Stored bans are not a live
firewall probe; a recent heartbeat is not proof of current protection. The ban
card distinguishes simulated bans in dry-run mode. Stale heartbeat warnings and
failed actions remain visible. More explanation is in Help rather than the footer.

Queued unblocks require a monitor in the matching mode. A timeout leaves the
outcome uncertain: inspect Actions before repeating. Result dialogs report the
actual command response. Exports and unblocks require an explicit profile.

## Existing deployment

```bash
sudo -u sshguard /opt/ssh-brute-force-detector/.venv/bin/gargoyle22
```

Choose Open dashboard when a service is already running. Starting a second monitor
against its database fails visibly; it does not replace the existing process.
An attached viewer does not stop the service when closed. If you start a monitor
from Gargoyle22, returning home stops only that child gracefully. Firewall entries
retain their configured expiry; closing the app does not instantly release them.

For an export choose a location writable by the service account, such as
`/var/lib/ssh-brute-force-detector/audit.json`. Existing files are not overwritten.

## Noninteractive commands

The original CLI remains available for scripts and diagnostics:

```bash
ssh-guard --config config.local.toml dashboard --once
ssh-guard init-config new-config.toml
```

`ssh-guard setup new-config.toml` now opens the same on-screen profile form.
No database schema change is required. Native Windows curses is not included;
use SSH to the Linux VM. Images in `docs/previews/` are renderings of the actual
layout with synthetic events, not proof of real network enforcement.
