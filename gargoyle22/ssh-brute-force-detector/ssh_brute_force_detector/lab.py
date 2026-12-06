"""Create synthetic local inputs without contacting a server or firewall."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

from .config import DEFAULT_CONFIG


def create_lab(directory):
    root = Path(directory).expanduser().resolve()
    # Exclusive creation prevents overwriting a user's existing data.
    root.mkdir(mode=0o700, parents=False, exist_ok=False)
    config = DEFAULT_CONFIG.replace('path = "/var/log/auth.log"', 'path = "auth.log"')
    config = config.replace('from_start = false', 'from_start = true')
    start = datetime.now(timezone.utc) - timedelta(seconds=20)
    lines = []
    scenarios = [("203.0.113.10", 5), ("198.51.100.20", 2),
                 ("2001:db8::10", 5), ("127.0.0.1", 5)]
    for ip, count in scenarios:
        for _ in range(count):
            stamp = (start + timedelta(seconds=len(lines))).isoformat()
            lines.append(f"{stamp} lab sshd[123]: Failed password for student from {ip} port 42000 ssh2\n")
    (root / "config.toml").write_text(config, encoding="utf-8")
    (root / "auth.log").write_text("".join(lines), encoding="utf-8")
    (root / "README.txt").write_text(
        "Synthetic SSH lab. These log entries are invented, not real attacks.\n"
        "From the project directory, use the generated config path with --config.\n"
        "Replay auth.log with --output-db to a new database, or run monitor on Linux.\n"
        "Expected: 17 failures, 2 detections, 2 simulated bans; loopback exempt.\n"
        "Run monitor promptly: live detection ignores events older than 10 minutes.\n"
        "Use a new directory to reset the lab. Never use --enforce for this exercise.\n",
        encoding="utf-8",
    )
    return {"type": "lab_created", "directory": str(root),
            "config": str(root / "config.toml"), "log": str(root / "auth.log"),
            "expected_detections": 2, "mode": "dry-run",
            "note": "Synthetic inputs only. No network requests or firewall changes."}
