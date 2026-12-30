"""PostgreSQL database backend and schema verification CLI for Lab Computer Status Monitor.

Supports any PostgreSQL 14+ instance (local PostgreSQL or Cloud PostgreSQL on
Supabase / Neon / Render) via `DATABASE_URL` (`psycopg[binary]`).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
from pathlib import Path
from typing import Any, Callable, TypeVar
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

# Allow running directly as `python -m server.db` or `python server/db.py`
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from common.config import (  # noqa: E402
    HISTORY_RETENTION_PER_MACHINE,
    MAX_RECENT_ALERTS,
    load_env_file,
)

T = TypeVar("T")

_UPSERT_MACHINE_SQL = """
INSERT INTO machines (
    machine_id, hostname, lab_room, ip_address, os_info, architecture,
    cpu_cores, ram_total_gb, disk_total_gb, collector_backend, agent_version,
    registered_at, last_seen_at, last_metrics_at, last_heartbeat_at, last_metrics_json
) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
ON CONFLICT(machine_id) DO UPDATE SET
    hostname=excluded.hostname,
    lab_room=excluded.lab_room,
    ip_address=excluded.ip_address,
    os_info=excluded.os_info,
    architecture=excluded.architecture,
    cpu_cores=excluded.cpu_cores,
    ram_total_gb=excluded.ram_total_gb,
    disk_total_gb=excluded.disk_total_gb,
    collector_backend=excluded.collector_backend,
    agent_version=excluded.agent_version,
    registered_at=excluded.registered_at,
    last_seen_at=excluded.last_seen_at,
    last_metrics_at=excluded.last_metrics_at,
    last_heartbeat_at=excluded.last_heartbeat_at,
    last_metrics_json=excluded.last_metrics_json
"""

_UPSERT_ALERT_SQL = """
INSERT INTO alerts (id, ts, severity, category, machine_id, lab_room, message, acknowledged)
VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
ON CONFLICT(id) DO UPDATE SET acknowledged=excluded.acknowledged
"""

_INSERT_METRICS_SQL = """
INSERT INTO metrics_history (machine_id, ts, cpu_percent, ram_percent, disk_percent, net_sent_kbps, net_recv_kbps)
VALUES (%s, %s, %s, %s, %s, %s, %s)
"""


def is_postgres_url(url: str | None) -> bool:
    """Return True when a DSN points to PostgreSQL."""
    if not url:
        return False
    lowered = url.strip().lower()
    return lowered.startswith("postgres://") or lowered.startswith("postgresql://")


def mask_database_url(url: str) -> str:
    """Return DSN with credentials redacted for safe console/API display."""
    raw = url.strip()
    if not is_postgres_url(raw):
        return raw
    parts = urlsplit(raw)
    host = parts.hostname or "postgres"
    port = f":{parts.port}" if parts.port else ""
    if parts.username:
        auth = f"{parts.username}:***@"
    elif parts.password:
        auth = "***@"
    else:
        auth = ""
    return urlunsplit((parts.scheme, f"{auth}{host}{port}", parts.path, "", ""))


def normalize_postgres_url(url: str) -> str:
    """Normalize postgres:// scheme and add sslmode=require for hosted providers if omitted."""
    parts = urlsplit(url.strip())
    scheme = "postgresql" if parts.scheme.lower() == "postgres" else parts.scheme
    query_items = dict(parse_qsl(parts.query, keep_blank_values=True))
    host = (parts.hostname or "").lower()
    needs_ssl = any(domain in host for domain in (".supabase.co", ".supabase.com", ".neon.tech", ".render.com"))
    if needs_ssl and "sslmode" not in query_items:
        query_items["sslmode"] = "require"
    new_query = urlencode(query_items)
    return urlunsplit((scheme, parts.netloc, parts.path, new_query, parts.fragment))


def _machine_params(m: dict[str, Any], metrics_json: str) -> tuple[Any, ...]:
    return (
        m["machine_id"],
        m["hostname"],
        m["lab_room"],
        m["ip_address"],
        m["os_info"],
        m["architecture"],
        m["cpu_cores"],
        m["ram_total_gb"],
        m["disk_total_gb"],
        m["collector_backend"],
        m["agent_version"],
        m["registered_at"],
        m["last_seen_at"],
        m["last_metrics_at"],
        m["last_heartbeat_at"],
        metrics_json,
    )


def _alert_params(a: dict[str, Any]) -> tuple[Any, ...]:
    return (
        a["id"],
        a["ts"],
        a["severity"],
        a["category"],
        a["machine_id"],
        a["lab_room"],
        a["message"],
        1 if a.get("acknowledged") else 0,
    )


class LabDatabase:
    """Thread-safe PostgreSQL persistence layer for Lab Computer Status Monitor."""

    def __init__(
        self,
        database_url: str,
        *,
        connector: Callable[[str], Any] | None = None,
    ) -> None:
        raw_url = (database_url or "").strip()
        if not is_postgres_url(raw_url):
            raise ValueError("DATABASE_URL phải là chuỗi kết nối PostgreSQL hợp lệ (postgresql://...).")

        self._lock = threading.RLock()
        self.dialect = "postgres"
        self._dsn = normalize_postgres_url(raw_url)
        self.target_display = mask_database_url(self._dsn)
        self._custom_connector = connector

        self._pg_errors: tuple[type[BaseException], ...] = (OSError,)
        self._conn: Any = None
        self._open_connection()
        self.init_schema()

    def _open_connection(self) -> None:
        if self._custom_connector is not None:
            self._conn = self._custom_connector(self._dsn)
            return

        try:
            import psycopg
            from psycopg.rows import dict_row
        except ImportError as exc:  # pragma: no cover - verified at runtime when psycopg missing
            raise RuntimeError(
                'Cần cài đặt `psycopg[binary]` để kết nối PostgreSQL (`pip install "psycopg[binary]"`).'
            ) from exc

        self._pg_errors = (psycopg.OperationalError, psycopg.InterfaceError)
        # prepare_threshold=None ensures compatibility with Supabase/PgBouncer transaction poolers.
        self._conn = psycopg.connect(
            self._dsn,
            row_factory=dict_row,
            prepare_threshold=None,
            connect_timeout=10,
            autocommit=False,
        )

    def close(self) -> None:
        """Close the PostgreSQL connection cleanly."""
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                except Exception:
                    pass
                self._conn = None

    def _run(self, op: Callable[[Any], T], *, retry_reconnect: bool = True) -> T:
        with self._lock:
            if self._conn is None:
                self._open_connection()
            attempts = 2 if retry_reconnect else 1
            last_exc: BaseException | None = None
            for attempt in range(attempts):
                try:
                    return op(self._conn)
                except BaseException as exc:
                    try:
                        self._conn.rollback()
                    except Exception:
                        pass
                    if isinstance(exc, self._pg_errors) and attempt + 1 < attempts:
                        last_exc = exc
                        self.close()
                        self._open_connection()
                        continue
                    raise
            assert last_exc is not None
            raise last_exc

    @staticmethod
    def _fetchall_dicts(cur: Any) -> list[dict[str, Any]]:
        rows = cur.fetchall()
        return [r if isinstance(r, dict) else dict(r) for r in rows]

    def init_schema(self) -> None:
        """Create PostgreSQL tables and indexes idempotently."""
        def _op(conn: Any) -> None:
            cur = conn.cursor()
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS machines (
                    machine_id TEXT PRIMARY KEY,
                    hostname TEXT,
                    lab_room TEXT,
                    ip_address TEXT,
                    os_info TEXT,
                    architecture TEXT,
                    cpu_cores INTEGER,
                    ram_total_gb REAL,
                    disk_total_gb REAL,
                    collector_backend TEXT,
                    agent_version TEXT,
                    registered_at REAL,
                    last_seen_at REAL,
                    last_metrics_at REAL,
                    last_heartbeat_at REAL,
                    last_metrics_json TEXT
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS metrics_history (
                    id BIGSERIAL PRIMARY KEY,
                    machine_id TEXT NOT NULL,
                    ts REAL NOT NULL,
                    cpu_percent REAL,
                    ram_percent REAL,
                    disk_percent REAL,
                    net_sent_kbps REAL,
                    net_recv_kbps REAL
                )
                """
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_metrics_machine_ts ON metrics_history (machine_id, ts);"
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS alerts (
                    id TEXT PRIMARY KEY,
                    ts REAL NOT NULL,
                    severity TEXT NOT NULL,
                    category TEXT NOT NULL,
                    machine_id TEXT NOT NULL,
                    lab_room TEXT,
                    message TEXT NOT NULL,
                    acknowledged INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            conn.commit()

        self._run(_op, retry_reconnect=False)

    def load_snapshot_data(
        self,
        history_limit: int = HISTORY_RETENTION_PER_MACHINE,
        alerts_limit: int = MAX_RECENT_ALERTS,
    ) -> tuple[list[dict[str, Any]], dict[str, list[dict[str, Any]]], list[dict[str, Any]]]:
        """Load persisted machines, per-machine history, and recent alerts."""
        def _op(conn: Any) -> tuple[list[dict[str, Any]], dict[str, list[dict[str, Any]]], list[dict[str, Any]]]:
            cur = conn.cursor()
            cur.execute("SELECT * FROM machines")
            machines = self._fetchall_dicts(cur)

            history_by_machine: dict[str, list[dict[str, Any]]] = {}
            for row in machines:
                mid = row["machine_id"]
                cur.execute(
                    """
                    SELECT ts, cpu_percent, ram_percent, disk_percent, net_sent_kbps, net_recv_kbps
                    FROM metrics_history
                    WHERE machine_id = %s
                    ORDER BY ts DESC
                    LIMIT %s
                    """,
                    (mid, history_limit),
                )
                hist_rows = self._fetchall_dicts(cur)
                hist_rows.reverse()
                history_by_machine[mid] = hist_rows

            cur.execute(
                "SELECT id, ts, severity, category, machine_id, lab_room, message, acknowledged "
                "FROM alerts ORDER BY ts DESC LIMIT %s",
                (alerts_limit,),
            )
            alerts = self._fetchall_dicts(cur)
            alerts.reverse()
            return machines, history_by_machine, alerts

        return self._run(_op)

    def upsert_machine(self, m: dict[str, Any], metrics_snapshot: dict[str, Any]) -> None:
        """Persist current machine profile and latest metric snapshot."""
        params = _machine_params(m, json.dumps(metrics_snapshot, ensure_ascii=False))

        def _op(conn: Any) -> None:
            cur = conn.cursor()
            cur.execute(_UPSERT_MACHINE_SQL, params)
            conn.commit()

        self._run(_op)

    def insert_metrics_point(
        self,
        machine_id: str,
        ts: float,
        cpu_percent: float,
        ram_percent: float,
        disk_percent: float,
        net_sent_kbps: float,
        net_recv_kbps: float,
        *,
        prune: bool = False,
    ) -> None:
        """Append one telemetry point and optionally prune history above 5000 rows."""
        params = (machine_id, ts, cpu_percent, ram_percent, disk_percent, net_sent_kbps, net_recv_kbps)

        def _op(conn: Any) -> None:
            cur = conn.cursor()
            cur.execute(_INSERT_METRICS_SQL, params)
            if prune:
                cur.execute(
                    "DELETE FROM metrics_history WHERE id NOT IN "
                    "(SELECT id FROM metrics_history ORDER BY id DESC LIMIT 5000)"
                )
            conn.commit()

        self._run(_op)

    def insert_alert(self, alert: dict[str, Any]) -> None:
        """Insert or update an alert record by alert ID."""
        params = _alert_params(alert)

        def _op(conn: Any) -> None:
            cur = conn.cursor()
            cur.execute(_UPSERT_ALERT_SQL, params)
            conn.commit()

        self._run(_op)

    def delete_machine(self, machine_id: str) -> None:
        """Remove a machine and its telemetry history."""
        def _op(conn: Any) -> None:
            cur = conn.cursor()
            cur.execute("DELETE FROM machines WHERE machine_id = %s", (machine_id,))
            cur.execute("DELETE FROM metrics_history WHERE machine_id = %s", (machine_id,))
            conn.commit()

        self._run(_op)

    def acknowledge_alerts(self, alert_id: str | None = None) -> None:
        """Mark one or all alerts as acknowledged."""
        def _op(conn: Any) -> None:
            cur = conn.cursor()
            if alert_id is None:
                cur.execute("UPDATE alerts SET acknowledged = 1 WHERE acknowledged = 0")
            else:
                cur.execute("UPDATE alerts SET acknowledged = 1 WHERE id = %s", (alert_id,))
            conn.commit()

        self._run(_op)

    def get_info(self) -> dict[str, Any]:
        """Return PostgreSQL metadata and table row counts."""
        def _op(conn: Any) -> dict[str, Any]:
            cur = conn.cursor()
            counts: dict[str, int] = {}
            for table in ("machines", "metrics_history", "alerts"):
                cur.execute(f"SELECT COUNT(*) AS cnt FROM {table}")
                row = cur.fetchone()
                val = row["cnt"] if isinstance(row, dict) else row[0]
                counts[table] = int(val)
            return {
                "engine": "postgresql",
                "target": self.target_display,
                "counts": counts,
            }

        return self._run(_op)


def _cli(argv: list[str] | None = None) -> int:
    load_env_file()
    parser = argparse.ArgumentParser(description="Lab Monitor PostgreSQL Schema & Connection Verification CLI")
    parser.add_argument("--database-url", default=os.environ.get("DATABASE_URL", ""), help="PostgreSQL DSN (postgresql://...)")
    parser.add_argument("--check", action="store_true", help="Ensure tables exist and print row counts")
    args = parser.parse_args(argv)

    dsn = (args.database_url or "").strip()
    if not is_postgres_url(dsn):
        print(
            "ERROR: Chưa có DATABASE_URL PostgreSQL. Hãy điền DATABASE_URL=postgresql://... vào file .env "
            "hoặc truyền --database-url.",
            file=sys.stderr,
        )
        return 2

    db = LabDatabase(database_url=dsn)
    try:
        info = db.get_info()
        print(f"[DB OK] engine={info['engine']} target={info['target']} counts={info['counts']}", flush=True)
    finally:
        db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli())
