"""Default configuration constants and lightweight .env loader for Lab Computer Status Monitor."""

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
WEB_DIR = BASE_DIR / "web"

DEFAULT_BIND_HOST = "0.0.0.0"
DEFAULT_SERVER_HOST = "127.0.0.1"
DEFAULT_TCP_PORT = 9000
DEFAULT_UDP_PORT = 9001
DEFAULT_HTTP_PORT = 8080


def load_env_file(env_path: Path | str | None = None) -> None:
    """Load simple KEY=VALUE lines from .env into os.environ without overwriting existing vars."""
    target = Path(env_path) if env_path is not None else (BASE_DIR / ".env")
    if not target.is_file():
        return
    for raw_line in target.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key:
            os.environ.setdefault(key, value)

# Timing defaults (seconds)
DEFAULT_HEARTBEAT_INTERVAL = 2.0
DEFAULT_METRICS_INTERVAL = 5.0
DEFAULT_DELAYED_TIMEOUT = 7.0
DEFAULT_OFFLINE_TIMEOUT = 12.0
WATCHDOG_POLL_INTERVAL = 1.0

# Resource alert thresholds (percentage)
CPU_WARN_THRESHOLD = 85.0
RAM_WARN_THRESHOLD = 85.0
DISK_WARN_THRESHOLD = 90.0

# Retention limits
HISTORY_RETENTION_PER_MACHINE = 360
MAX_RECENT_PACKETS = 200
MAX_RECENT_ALERTS = 300

