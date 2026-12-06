# Start here: Gargoyle22

## Requirements

Python 3.11 or newer. No third-party runtime Python packages are required for UTC.
Open a terminal in the extracted folder containing README.md and pyproject.toml.
On Windows replace `python` with `py -3` if needed; on Linux it may be `python3`.
Demo and replay work without administrator privileges. Windows has not been run
in this release environment. Live monitoring and firewall enforcement need Linux.

## Interactive alternative

On Linux, run `python -m ssh_brute_force_detector ui`. Choose 6 to create a synthetic lab and 3 to watch its events. See [TERMINAL.md](TERMINAL.md) for controls. Existing deployed users should follow [UPGRADE.md](UPGRADE.md).

## 1. See a complete demonstration

```bash
python -m ssh_brute_force_detector --version
python -m ssh_brute_force_detector demo
```

The command prints JSON records. A `detection` record identifies a suspected source;
an `action` record shows the simulated response. The final `replay_summary` should
contain `detections: 2` and `simulated_actions: 2` inside `counters`.
No connection is made to any SSH server and no firewall rules change.

## 2. Create your own inspectable lab

```bash
python -m ssh_brute_force_detector init-lab my-lab
python -m ssh_brute_force_detector replay my-lab/auth.log --output-db my-lab/replay.sqlite3
```

`init-lab` requires a new directory with an existing parent. It creates a configuration
and 17 synthetic failures: five each from two suspicious addresses, two from a
benign address, and five from trusted loopback. Expected result: two simulated bans.
Replay uses event time, so the log continues to work on later days.

To inspect replay state, create `my-lab/inspect.toml` containing:

```toml
[monitor]
database = "replay.sqlite3"
```

Then run:

```bash
python -m ssh_brute_force_detector --config my-lab/inspect.toml status
python -m ssh_brute_force_detector --config my-lab/inspect.toml events --limit 5
python -m ssh_brute_force_detector --config my-lab/inspect.toml bans
python -m ssh_brute_force_detector --config my-lab/inspect.toml export my-lab/audit.json
```

Output database and export paths must be new. Use a new lab directory for a fresh
exercise. Relative database and log paths in configuration resolve beside that
configuration file, not beside your terminal's current directory.

## 3. Watch a local file on Linux

Create another lab and start promptly, within ten minutes:

```bash
python -m ssh_brute_force_detector init-lab live-lab
python -m ssh_brute_force_detector --config live-lab/config.toml check
python -m ssh_brute_force_detector --config live-lab/config.toml monitor
```

It reads the generated entries, produces two simulated bans, and continues waiting
for new lines. Leave it running and open another terminal in the project folder:

```bash
python -m ssh_brute_force_detector --config live-lab/config.toml status
python -m ssh_brute_force_detector --config live-lab/config.toml unban 203.0.113.10
```

The unblock may initially report `queued`; wait for the monitor's applied action.
Stop monitoring with Ctrl+C. Restarting resumes at its saved reading position.
The two commands above demonstrate stored state and manual release without using
a real firewall. Never use `--enforce` for the synthetic lab.

## 4. Install the command

Optional installation from the source directory:

```bash
python -m venv .venv
```

Activate on Linux/macOS with `source .venv/bin/activate`, or in Windows PowerShell
with `.venv\Scripts\Activate.ps1`. If activation is unavailable, use the virtual
environment's Python executable directly. Install and run:

```bash
python -m pip install .
ssh-guard demo
```

For an offline runtime install, use the included wheel instead of `.`:

```bash
python -m pip install dist/ssh_brute_force_detector-0.5.0-py3-none-any.whl
```

The source installation uses setuptools as a build dependency and may download
build tools. The wheel needs no third-party runtime dependencies. The separate
`ssh-guard-firewall` command is for the restricted deployment helper; installing
it alone does not grant privileges or enable blocking.

## 5. Protect an actual Linux lab server

Follow [DEPLOYMENT.md](DEPLOYMENT.md) in order. It covers the service account,
root-owned installation, log access, both management allowlists, sudoers validation,
the independent firewall policy, and systemd service setup. The service starts in
dry-run mode. Switch to enforcement only after checking the actual source IPs
and SSH ports. Follow [TESTING.md](TESTING.md) for separate-client connectivity checks.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| No module named ssh_brute_force_detector | Open the extracted project folder, or install the wheel in the Python environment you are using. |
| Unsupported Python / missing tomllib | Use Python 3.11 or later. |
| File exists | Lab directories, replay databases and exports deliberately refuse to overwrite; choose a new path. |
| No state database yet | Run the monitor or point your inspection config to the saved replay database. |
| No live detections | Use fresh events, correct log source, and the expected threshold; normal live monitoring starts at the end on first run. |
| Permission denied reading logs | Give the service account the appropriate read-only log or journal access. |
| Helper unavailable | Complete the Linux deployment; demo and replay do not require the helper. |
| Queued unblock | A monitor in the matching mode must apply it; inspect its output. |

## Explain it in your presentation

Python reads SSH authentication records, extracts the IP and timestamp, and counts
failures per IP during a sliding ten-minute window. Five failures trigger a suspected
brute-force decision. SQLite preserves evidence and state. Trusted IPs are exempt.
In enforcement mode a restricted helper installs temporary nftables entries for new
SSH connections. This is rule-based detection, not machine learning. A threshold
crossing is evidence to investigate, not proof of malicious intent.
