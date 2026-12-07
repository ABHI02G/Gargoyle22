<div align="center">

# Gargoyle22

### Watch the logs. Catch the pattern. Guard the gate.

**SSH brute-force detection with a live terminal dashboard and temporary firewall bans.**

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/Live_monitoring-Linux-FCC624?style=flat-square&logo=linux&logoColor=black)
![Interface](https://img.shields.io/badge/Interface-Terminal-5FD7D7?style=flat-square)
![Firewall](https://img.shields.io/badge/Firewall-nftables-AF87FF?style=flat-square)

[Quick start](#quick-start) · [Dashboard](#inside-the-dashboard) · [How it works](#how-it-works) · [Documentation](#documentation)

</div>

---

Gargoyle22 turns SSH authentication logs into an actionable view of login activity. It identifies repeated failures from a source address, records the evidence, and—when enforcement is explicitly enabled—applies a temporary firewall ban.

Start in **dry-run**, investigate through the dashboard, and enable blocking when your configuration is ready.

## Gargoyle22 Overview with synthetic demonstration data:
<img src="https://github.com/ABHI02G/Gargoyle22/blob/main/gargoyle22/ssh-brute-force-detector/docs/previews/control-center.png?raw=true">
<img src="https://github.com/ABHI02G/Gargoyle22/blob/main/gargoyle22/ssh-brute-force-detector/docs/previews/overview.png?raw=true">
<img src="https://github.com/ABHI02G/Gargoyle22/blob/main/gargoyle22/ssh-brute-force-detector/docs/previews/profile-form.png?raw=true">



*Rendered Overview using synthetic lab data. Source counts summarize the loaded event sample; stored bans are not a live firewall probe.*

## Why Gargoyle22?

| Capability | What you get |
|---|---|
| **Live SSH monitoring** | Follow authentication events from the system journal or a log file. |
| **Configurable detection** | Choose a failure threshold, detection window, and ban duration. |
| **Temporary blocking** | Apply IPv4 and IPv6 bans with nftables through a restricted privileged helper. |
| **Interactive investigation** | Filter events, inspect details, review actions, and export audit snapshots. |
| **Trusted management access** | Exempt configured management addresses using explicit allowlists. |
| **Dry-run and synthetic demo** | Explore detection without making firewall changes. |
| **Background operation** | Enable monitoring at boot and attach the dashboard when needed. |
| **Persistent records** | Keep events, decisions, and action state in SQLite. |

## Quick start

### 1 · Download the complete release

Use the complete release ZIP that includes the `dist/` directory and bundled Python wheel. GitHub's automatically generated **Source code** ZIP is not the installer package.

Save the complete archive as `gargoyle22.zip`. From the download directory, extract, install, and open the console with one command:

```bash
unzip gargoyle22.zip -d gargoyle22-install && bash gargoyle22-install/ssh-brute-force-detector/install.sh
```

The installer asks for administrator access and, on a fresh installation, a trusted management IP or CIDR. Use the address you administer the server from—not the client you intend to block during testing.

**Installer requirements:** Ubuntu/Debian with systemd, Python 3.11+, an existing SSH server, sudo access, and access to distribution package repositories. Install `unzip` beforehand. The installer provisions `python3-venv`, `nftables`, and `sudo`, then installs the bundled wheel without downloading Python packages.

Existing application configuration, firewall policy, and database are preserved. Close any dashboard-owned monitor before upgrading, and extract each upgrade into a fresh directory.

### 2 · Open the console anytime

```bash
gargoyle22
```

Choose **Start dry-run** to watch detections without applying new firewall bans. No virtual-environment activation or project-directory navigation is needed after installation.

### 3 · Enable startup when ready

First close any dashboard-owned monitor with **Q**. Then:

```bash
gargoyle22 startup
```

This starts background monitoring in **dry-run** and enables it at boot. Open `gargoyle22` and choose **Open dashboard** to attach to the service.

For actual firewall enforcement:

```bash
gargoyle22 startup --enforce
```

Type `ENFORCE` at the confirmation prompt. Keep your management address in both the application allowlist and the independent firewall policy.

| Command | Purpose |
|---|---|
| `gargoyle22` | Open the interactive console. |
| `gargoyle22 startup` | Start and enable background dry-run monitoring. |
| `gargoyle22 startup --enforce` | Start and enable background enforcement after confirmation. |
| `gargoyle22 service-status` | Inspect the service state and recent output. |
| `gargoyle22 stop` | Stop the background monitor and disable boot startup. |

> Startup commands are supplied by the system installer. Closing an attached dashboard leaves the service running. Stopping monitoring or switching to dry-run does not immediately remove existing firewall bans; those retain their expiry.

## Inside the dashboard

A focused workspace for monitoring and investigation, controlled from your terminal.

| View | What it shows |
|---|---|
| **Overview** | Summary cards, recent events, source failure counts, and recent actions. |
| **Events** | Login outcomes, timestamps, source addresses, users, and dispositions. |
| **Bans** | Stored ban state, remaining time, and detection reasons. |
| **Actions** | Requested operations, completion state, and failures. |
| **System** | Monitor output and diagnostic information. |

| Key | Action |
|---|---|
| `0`–`4` | Switch views. |
| `/` | Filter records. |
| `↑` / `↓` | Navigate records. |
| `Enter` | Inspect details in record views. |
| `U` | Request an unblock, with confirmation. |
| `E` | Export an audit snapshot. |
| `H` | Open help. |
| `Q` | Return or exit the current view. |

Use a terminal of at least **80 × 24**. A wider terminal reveals more context and the expanded Overview layout.

## How it works

```mermaid
flowchart TD
    L[SSH authentication logs] --> P[Parse and classify events]
    P --> D{Failure threshold reached?}
    D -->|No| S[(SQLite audit history)]
    D -->|Yes| M{Selected mode}
    M -->|Dry-run| R[Record simulated action]
    M -->|Enforce| H[Restricted firewall helper]
    H --> N[Temporary nftables ban]
    R --> S
    N --> S
    S --> U[Terminal dashboard and exports]
```

1. **Observe:** Read SSH authentication events from the selected source.
2. **Evaluate:** Count qualifying failures by source address within the configured time window.
3. **Respond:** Simulate an action in dry-run, or request a temporary block in enforcement mode.
4. **Review:** Inspect the event and action history through the dashboard or an exported snapshot.

For example, a rule of **5 failures within 600 seconds** can trigger a temporary ban. Ban duration is configurable; the recorded lab demonstration uses **60 seconds** to make expiry and reconnection visible.

The monitor runs under a dedicated service account. Firewall changes pass through a separate helper with a root-owned policy, while nftables handles timed blocking of new SSH connections on configured ports.

## Demonstration

The recorded two-VM lab walkthrough covers:

- Failed client logins appearing in the server dashboard.
- A detected source entering the ban list.
- A new SSH connection timing out during the ban.
- Successful reconnection after the ban expires.
- Event filtering, audit export, and background-service checks.

**Demo asset:** `Gargoyle22-Demo-Natural-Voice.mp4` — a narrated 1080p walkthrough, prepared for the project's release downloads.

The recording uses an isolated host-only network. A stored ban record is useful audit evidence; a separate connection test demonstrates its effect on traffic.

## Try detection without installation

From the source project directory, with Python 3.11 or later:

```bash
python3 -m ssh_brute_force_detector demo
python3 -m ssh_brute_force_detector replay examples/auth.log
```

These commands use synthetic or supplied logs and do not apply firewall bans.

To open the terminal interface directly from source on Linux:

```bash
python3 -m ssh_brute_force_detector ui
```

Source execution is useful for development. Use the complete release installer for the deployed service, privileged helper, and startup commands.

## Built with

| Component | Technology |
|---|---|
| Application and command-line interface | Python standard library |
| Terminal interface | curses |
| Event and action storage | SQLite |
| Configuration | TOML |
| Authentication log input | systemd journal or log files |
| Firewall enforcement | nftables |
| Background service | systemd |
| Packaging | Python wheel and source distribution |
| Automated checks | unittest and GitHub Actions workflow |

The core application has **no third-party Python runtime dependencies**. Live operation still requires the relevant Linux system utilities and permissions.

## Validation

The latest local validation completed **156 automated tests**, plus an installed terminal-interface smoke test and a real-terminal confirmation-prompt check. This is a recorded local result, not a claim that hosted CI has already run.

Run the suite from the source directory:

```bash
python3 -m unittest discover -s tests -q
```

The supplied GitHub Actions workflow tests Python 3.11, 3.12, and 3.13, builds distributions, and checks an installed wheel. Real firewall behavior and boot persistence should also be verified in the target Linux environment.

## Deployment notes

- **Dry-run is the default.** Enforcement requires an explicit action.
- **A detection is a signal, not a verdict.** Repeated failures indicate suspected brute force; they do not establish intent or prove compromise.
- **Keep management access trusted.** Application and helper allowlists are separate and should agree on your management addresses.
- **Use one monitor per database.** Attach to an existing service instead of starting a second session monitor.
- **Read health indicators accurately.** A recent heartbeat means the monitor reported activity; it does not prove firewall protection.
- **Check custom ports.** The installed firewall policy defaults to SSH port 22. Update it if your SSH service uses another port.

Gargoyle22 is a beta project for learning and controlled Linux deployment. It complements SSH hardening and operational monitoring.

## Documentation

| Guide | Contents |
|---|---|
| [Installation and startup](docs/ONE_COMMAND.md) | Installer, launcher, service controls, and deployment paths. |
| [Quick start](docs/QUICKSTART.md) | Walkthrough and first experiments. |
| [Terminal interface](docs/TERMINAL.md) | Navigation, forms, and monitor ownership. |
| [Architecture](docs/ARCHITECTURE.md) | Components and implementation details. |
| [Deployment](docs/DEPLOYMENT.md) | Service and firewall setup. |
| [Testing](docs/TESTING.md) | Validation procedures. |
| [Upgrading](docs/UPGRADE.md) | Existing-installation guidance. |
| [Changelog](CHANGELOG.md) | Project changes. |

---

<div align="center">

**Gargoyle22** · Visibility before action. Evidence after action.

</div>
