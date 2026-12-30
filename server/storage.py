"""Thread-safe state store, PostgreSQL persistence, anti-spam guardrails, alert engine, and SSE broadcaster."""

from __future__ import annotations

import csv
import io
import json
import queue
import re
import threading
import time
import uuid
from collections import deque
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from server.notifier import WebhookNotifier

from common.config import (
    CPU_WARN_THRESHOLD,
    DISK_WARN_THRESHOLD,
    HISTORY_RETENTION_PER_MACHINE,
    MAX_RECENT_ALERTS,
    MAX_RECENT_PACKETS,
    RAM_WARN_THRESHOLD,
)
from common.protocol import MessageType
from server.db import LabDatabase, is_postgres_url

MAX_QR_DEVICES = 80


def _sanitize_text(raw: Any, fallback: str, max_len: int) -> str:
    """Strip ASCII control characters and bound string length safely."""
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", " ", str(raw or "")).strip()
    return cleaned[:max_len] or fallback


class MonitorStore:
    """Central thread-safe state store for lab workstations, alerts, and packet logs."""

    def __init__(
        self,
        database_url: str | None = None,
        cpu_warn: float = CPU_WARN_THRESHOLD,
        ram_warn: float = RAM_WARN_THRESHOLD,
        disk_warn: float = DISK_WARN_THRESHOLD,
        notifier: WebhookNotifier | None = None,
        db: LabDatabase | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self.cpu_warn = float(cpu_warn)
        self.ram_warn = float(ram_warn)
        self.disk_warn = float(disk_warn)
        self.notifier = notifier
        self._history_inserts = 0

        self.started_at = time.time()
        self.machines: dict[str, dict[str, Any]] = {}
        self.history: dict[str, deque[dict[str, Any]]] = {}
        self.alerts: deque[dict[str, Any]] = deque(maxlen=MAX_RECENT_ALERTS)
        self.packets: deque[dict[str, Any]] = deque(maxlen=MAX_RECENT_PACKETS)
        self._subscribers: set[queue.Queue[dict[str, Any]]] = set()
        self._offline_events: dict[str, deque[float]] = {}
        self._rate_buckets: dict[str, deque[float]] = {}

        self.stats: dict[str, int] = {
            "tcp_frames_rx": 0,
            "tcp_frames_tx": 0,
            "tcp_bytes_rx": 0,
            "tcp_bytes_tx": 0,
            "udp_packets_rx": 0,
            "udp_packets_tx": 0,
            "udp_bytes_rx": 0,
            "udp_bytes_tx": 0,
            "protocol_errors": 0,
            "active_tcp_clients": 0,
        }

        self._db: LabDatabase | None = db
        if self._db is None and is_postgres_url(database_url):
            assert database_url is not None
            self._db = LabDatabase(database_url=database_url)
        if self._db is not None:
            self._load_from_db()

    def close(self) -> None:
        """Close the underlying database connection cleanly."""
        with self._lock:
            if self._db is not None:
                self._db.close()
                self._db = None

    def get_database_info(self) -> dict[str, Any]:
        """Return active persistence backend summary without issuing heavy queries."""
        with self._lock:
            if self._db is None:
                return {"engine": "memory", "target": "In-memory (chưa cấu hình DATABASE_URL PostgreSQL)"}
            return {
                "engine": "postgresql",
                "target": self._db.target_display,
            }

    # ------------------------------------------------------------------
    # Database recovery & persistence
    # ------------------------------------------------------------------

    def _load_from_db(self) -> None:
        assert self._db is not None
        machines_rows, history_map, alert_rows = self._db.load_snapshot_data(
            history_limit=HISTORY_RETENTION_PER_MACHINE,
            alerts_limit=MAX_RECENT_ALERTS,
        )
        for row in machines_rows:
            metrics_data = json.loads(row["last_metrics_json"]) if row["last_metrics_json"] else {}
            mid = row["machine_id"]
            self.machines[mid] = {
                "machine_id": mid,
                "hostname": row["hostname"] or mid,
                "lab_room": row["lab_room"] or "UNKNOWN",
                "ip_address": row["ip_address"] or "0.0.0.0",
                "os_info": row["os_info"] or "Unknown",
                "architecture": row["architecture"] or "",
                "cpu_cores": row["cpu_cores"] or 0,
                "ram_total_gb": row["ram_total_gb"] or 0.0,
                "disk_total_gb": row["disk_total_gb"] or 0.0,
                "collector_backend": row["collector_backend"] or "unknown",
                "agent_version": row["agent_version"] or "1.0.0",
                "status": "OFFLINE",
                "connection_state": "DISCONNECTED",
                "tcp_session_id": None,
                "graceful_shutdown": False,
                "registered_at": row["registered_at"] or 0.0,
                "last_seen_at": row["last_seen_at"] or 0.0,
                "last_metrics_at": row["last_metrics_at"],
                "last_heartbeat_at": row["last_heartbeat_at"],
                "heartbeat_interval": 2.0,
                "metrics_interval": 5.0,
                "cpu_percent": metrics_data.get("cpu_percent", 0.0),
                "cpu_per_core": metrics_data.get("cpu_per_core", []),
                "ram_percent": metrics_data.get("ram_percent", 0.0),
                "ram_used_gb": metrics_data.get("ram_used_gb", 0.0),
                "disk_percent": metrics_data.get("disk_percent", 0.0),
                "disk_used_gb": metrics_data.get("disk_used_gb", 0.0),
                "disk_mount": metrics_data.get("disk_mount", ""),
                "disk_partitions": metrics_data.get("disk_partitions", []),
                "net_sent_kbps": metrics_data.get("net_sent_kbps", 0.0),
                "net_recv_kbps": metrics_data.get("net_recv_kbps", 0.0),
                "uptime_sec": metrics_data.get("uptime_sec", 0),
                "process_count": metrics_data.get("process_count", 0),
                "udp_last_seq": 0,
                "udp_packets_received": 0,
                "udp_packets_lost": 0,
                "udp_rtt_ms": None,
                "udp_source": None,
                "tcp_packets_received": 0,
                "tcp_source": None,
                "warnings": [],
            }
            self.history[mid] = deque(
                history_map.get(mid, []),
                maxlen=HISTORY_RETENTION_PER_MACHINE,
            )

        for item in alert_rows:
            item["acknowledged"] = bool(item["acknowledged"])
            self.alerts.append(item)

    def _persist_machine(self, m: dict[str, Any]) -> None:
        if self._db is None:
            return
        metrics_snapshot = {
            "cpu_percent": m["cpu_percent"],
            "cpu_per_core": m["cpu_per_core"],
            "ram_percent": m["ram_percent"],
            "ram_used_gb": m["ram_used_gb"],
            "disk_percent": m["disk_percent"],
            "disk_used_gb": m["disk_used_gb"],
            "disk_mount": m["disk_mount"],
            "disk_partitions": m["disk_partitions"],
            "net_sent_kbps": m["net_sent_kbps"],
            "net_recv_kbps": m["net_recv_kbps"],
            "uptime_sec": m["uptime_sec"],
            "process_count": m["process_count"],
        }
        self._db.upsert_machine(m, metrics_snapshot)

    # ------------------------------------------------------------------
    # Event broadcasting (SSE)
    # ------------------------------------------------------------------

    def subscribe(self) -> queue.Queue[dict[str, Any]]:
        """Subscribe a dashboard client to real-time SSE events."""
        q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=250)
        with self._lock:
            self._subscribers.add(q)
        return q

    def unsubscribe(self, q: queue.Queue[dict[str, Any]]) -> None:
        """Remove an SSE client queue."""
        with self._lock:
            self._subscribers.discard(q)

    def _broadcast(self, event_type: str, data: Any) -> None:
        event = {"event": event_type, "data": data}
        dead: list[queue.Queue[dict[str, Any]]] = []
        for q in self._subscribers:
            try:
                q.put_nowait(event)
            except queue.Full:
                try:
                    q.get_nowait()
                    q.put_nowait(event)
                except (queue.Empty, queue.Full):
                    dead.append(q)
        for q in dead:
            self._subscribers.discard(q)

    # ------------------------------------------------------------------
    # Alerts & packet logging
    # ------------------------------------------------------------------

    def _add_alert(
        self,
        severity: str,
        category: str,
        machine_id: str,
        lab_room: str,
        message: str,
        ts: float | None = None,
    ) -> dict[str, Any]:
        now = ts if ts is not None else time.time()
        alert = {
            "id": str(uuid.uuid4())[:12],
            "ts": now,
            "severity": severity,  # critical | warning | info | success
            "category": category,  # OFFLINE | DELAYED | RECOVERED | GOODBYE | CPU_HIGH | RAM_HIGH | DISK_HIGH
            "machine_id": machine_id,
            "lab_room": lab_room,
            "message": message,
            "acknowledged": False,
        }
        self.alerts.append(alert)
        if self._db is not None:
            self._db.insert_alert(alert)
        self._broadcast("alert", alert)
        if self.notifier is not None:
            self.notifier.enqueue(alert)
        return alert

    def record_packet(
        self,
        direction: str,
        transport: str,
        msg_type: int,
        machine_id: str,
        peer: tuple[str, int],
        size_bytes: int,
        summary: str = "",
    ) -> dict[str, Any]:
        """Record an incoming or outgoing protocol packet for the inspector UI."""
        with self._lock:
            pkt = {
                "ts": time.time(),
                "direction": direction,  # RX | TX
                "transport": transport,  # TCP | UDP
                "msg_type": MessageType.label(msg_type),
                "machine_id": machine_id,
                "peer": f"{peer[0]}:{peer[1]}",
                "size_bytes": size_bytes,
                "summary": summary,
            }
            self.packets.append(pkt)
            if direction == "RX":
                if transport == "TCP":
                    self.stats["tcp_frames_rx"] += 1
                    self.stats["tcp_bytes_rx"] += size_bytes
                elif transport == "UDP":
                    self.stats["udp_packets_rx"] += 1
                    self.stats["udp_bytes_rx"] += size_bytes
            else:
                if transport == "TCP":
                    self.stats["tcp_frames_tx"] += 1
                    self.stats["tcp_bytes_tx"] += size_bytes
                elif transport == "UDP":
                    self.stats["udp_packets_tx"] += 1
                    self.stats["udp_bytes_tx"] += size_bytes
            self._broadcast("packet", pkt)
            return pkt

    def increment_protocol_error(self) -> None:
        with self._lock:
            self.stats["protocol_errors"] += 1

    def adjust_tcp_clients(self, delta: int) -> None:
        with self._lock:
            self.stats["active_tcp_clients"] = max(0, self.stats["active_tcp_clients"] + delta)

    # ------------------------------------------------------------------
    # Protocol event handlers
    # ------------------------------------------------------------------

    def _ensure_machine(self, machine_id: str, ip_address: str = "0.0.0.0") -> dict[str, Any]:
        if machine_id not in self.machines:
            now = time.time()
            self.machines[machine_id] = {
                "machine_id": machine_id,
                "hostname": machine_id,
                "lab_room": "UNASSIGNED",
                "ip_address": ip_address,
                "os_info": "Unknown",
                "architecture": "",
                "cpu_cores": 0,
                "ram_total_gb": 0.0,
                "disk_total_gb": 0.0,
                "collector_backend": "unknown",
                "agent_version": "1.0.0",
                "status": "ONLINE",
                "connection_state": "DISCONNECTED",
                "tcp_session_id": None,
                "graceful_shutdown": False,
                "registered_at": now,
                "last_seen_at": now,
                "last_metrics_at": None,
                "last_heartbeat_at": None,
                "heartbeat_interval": 2.0,
                "metrics_interval": 5.0,
                "cpu_percent": 0.0,
                "cpu_per_core": [],
                "ram_percent": 0.0,
                "ram_used_gb": 0.0,
                "disk_percent": 0.0,
                "disk_used_gb": 0.0,
                "disk_mount": "",
                "disk_partitions": [],
                "net_sent_kbps": 0.0,
                "net_recv_kbps": 0.0,
                "uptime_sec": 0,
                "process_count": 0,
                "udp_last_seq": 0,
                "udp_packets_received": 0,
                "udp_packets_lost": 0,
                "udp_rtt_ms": None,
                "udp_source": None,
                "tcp_packets_received": 0,
                "tcp_source": None,
                "warnings": [],
            }
            self.history[machine_id] = deque(maxlen=HISTORY_RETENTION_PER_MACHINE)
        return self.machines[machine_id]

    def handle_register(
        self,
        payload: dict[str, Any],
        peer: tuple[str, int],
        session_id: str,
    ) -> tuple[dict[str, Any], dict[str, Any] | None]:
        """Handle TCP REGISTER frame. Returns (machine_snapshot, optional_alert)."""
        now = time.time()
        machine_id = str(payload.get("machine_id") or payload.get("hostname") or f"{peer[0]}:{peer[1]}")
        with self._lock:
            is_new = machine_id not in self.machines
            m = self._ensure_machine(machine_id, ip_address=str(payload.get("ip_address") or peer[0]))
            prev_status = m["status"]

            m["hostname"] = str(payload.get("hostname") or m["hostname"])
            m["lab_room"] = str(payload.get("lab_room") or m["lab_room"])
            m["ip_address"] = str(payload.get("ip_address") or peer[0])
            m["os_info"] = str(payload.get("os_info") or m["os_info"])
            m["architecture"] = str(payload.get("architecture") or m["architecture"])
            m["cpu_cores"] = int(payload.get("cpu_cores") or m["cpu_cores"])
            m["ram_total_gb"] = float(payload.get("ram_total_gb") or m["ram_total_gb"])
            m["disk_total_gb"] = float(payload.get("disk_total_gb") or m["disk_total_gb"])
            m["collector_backend"] = str(payload.get("collector_backend") or m["collector_backend"])
            m["agent_version"] = str(payload.get("agent_version") or m["agent_version"])
            m["heartbeat_interval"] = float(payload.get("heartbeat_interval") or m["heartbeat_interval"])
            m["metrics_interval"] = float(payload.get("metrics_interval") or m["metrics_interval"])

            if m["registered_at"] == 0.0:
                m["registered_at"] = now
            m["last_seen_at"] = now
            m["status"] = "ONLINE"
            m["connection_state"] = "CONNECTED"
            m["tcp_session_id"] = session_id
            m["graceful_shutdown"] = False
            m["tcp_packets_received"] += 1
            m["tcp_source"] = f"{peer[0]}:{peer[1]}"

            alert: dict[str, Any] | None = None
            if is_new:
                alert = self._add_alert(
                    "info",
                    "REGISTERED",
                    machine_id,
                    m["lab_room"],
                    f"Máy {machine_id} ({m['ip_address']}) đã đăng ký giám sát.",
                    now,
                )
            elif prev_status == "OFFLINE":
                recs = self._record_recovery(m, "kết nối TCP (REGISTER)", now)
                alert = recs[0] if recs else None

            self._persist_machine(m)
            snapshot = self._serialize_machine(m, now)
            self._broadcast("machine_update", snapshot)
            return snapshot, alert

    def handle_metrics(
        self,
        payload: dict[str, Any],
        peer: tuple[str, int],
        session_id: str,
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """Handle TCP METRICS frame. Returns (machine_snapshot, generated_alerts)."""
        now = time.time()
        machine_id = str(payload.get("machine_id") or f"{peer[0]}:{peer[1]}")
        generated_alerts: list[dict[str, Any]] = []

        with self._lock:
            m = self._ensure_machine(machine_id, ip_address=peer[0])
            prev_status = m["status"]

            m["last_seen_at"] = now
            m["last_metrics_at"] = now
            m["status"] = "ONLINE"
            m["connection_state"] = "CONNECTED"
            m["tcp_session_id"] = session_id
            m["graceful_shutdown"] = False
            m["tcp_packets_received"] += 1
            m["tcp_source"] = f"{peer[0]}:{peer[1]}"

            m["cpu_percent"] = float(payload.get("cpu_percent", m["cpu_percent"]))
            if "cpu_per_core" in payload:
                m["cpu_per_core"] = list(payload["cpu_per_core"])
            m["ram_percent"] = float(payload.get("ram_percent", m["ram_percent"]))
            m["ram_used_gb"] = float(payload.get("ram_used_gb", m["ram_used_gb"]))
            if payload.get("ram_total_gb"):
                m["ram_total_gb"] = float(payload["ram_total_gb"])
            m["disk_percent"] = float(payload.get("disk_percent", m["disk_percent"]))
            m["disk_used_gb"] = float(payload.get("disk_used_gb", m["disk_used_gb"]))
            if payload.get("disk_total_gb"):
                m["disk_total_gb"] = float(payload["disk_total_gb"])
            if "disk_mount" in payload:
                m["disk_mount"] = str(payload["disk_mount"])
            if "disk_partitions" in payload:
                m["disk_partitions"] = list(payload["disk_partitions"])
            m["net_sent_kbps"] = float(payload.get("net_sent_kbps", 0.0))
            m["net_recv_kbps"] = float(payload.get("net_recv_kbps", 0.0))
            m["uptime_sec"] = int(payload.get("uptime_sec", m["uptime_sec"]))
            m["process_count"] = int(payload.get("process_count", m["process_count"]))
            if payload.get("udp_rtt_ms") is not None:
                m["udp_rtt_ms"] = float(payload["udp_rtt_ms"])

            if prev_status == "OFFLINE":
                generated_alerts.extend(self._record_recovery(m, "dữ liệu trạng thái TCP (METRICS)", now))

            # Evaluate resource threshold alerts with 5% hysteresis
            generated_alerts.extend(self._evaluate_resource_warnings(m, now))

            point = {
                "ts": now,
                "cpu_percent": m["cpu_percent"],
                "ram_percent": m["ram_percent"],
                "disk_percent": m["disk_percent"],
                "net_sent_kbps": m["net_sent_kbps"],
                "net_recv_kbps": m["net_recv_kbps"],
            }
            self.history.setdefault(machine_id, deque(maxlen=HISTORY_RETENTION_PER_MACHINE)).append(point)
            if self._db is not None:
                self._history_inserts += 1
                self._db.insert_metrics_point(
                    machine_id,
                    now,
                    m["cpu_percent"],
                    m["ram_percent"],
                    m["disk_percent"],
                    m["net_sent_kbps"],
                    m["net_recv_kbps"],
                    prune=(self._history_inserts % 100 == 0),
                )

            self._persist_machine(m)
            snapshot = self._serialize_machine(m, now)
            self._broadcast("machine_update", snapshot)
            return snapshot, generated_alerts

    def handle_heartbeat(
        self,
        payload: dict[str, Any],
        peer: tuple[str, int],
    ) -> tuple[dict[str, Any], dict[str, Any] | None]:
        """Handle UDP HEARTBEAT datagram. Returns (machine_snapshot, optional_recovery_alert)."""
        now = time.time()
        machine_id = str(payload.get("machine_id") or f"{peer[0]}:{peer[1]}")
        seq = int(payload.get("seq", 0))

        with self._lock:
            m = self._ensure_machine(machine_id, ip_address=peer[0])
            prev_status = m["status"]

            if m["udp_last_seq"] > 0 and seq > m["udp_last_seq"] + 1:
                m["udp_packets_lost"] += seq - m["udp_last_seq"] - 1
            elif seq == 1 and m["udp_last_seq"] > 1:
                # Agent restarted and reset seq counter
                pass

            m["udp_last_seq"] = seq
            m["udp_packets_received"] += 1
            m["udp_source"] = f"{peer[0]}:{peer[1]}"
            if m["ip_address"] in ("0.0.0.0", ""):
                m["ip_address"] = peer[0]
            m["last_heartbeat_at"] = now
            m["last_seen_at"] = now
            m["status"] = "ONLINE"
            m["graceful_shutdown"] = False

            alert: dict[str, Any] | None = None
            if prev_status == "OFFLINE":
                recs = self._record_recovery(m, f"UDP Heartbeat (seq={seq})", now)
                alert = recs[0] if recs else None

            self._persist_machine(m)
            snapshot = self._serialize_machine(m, now)
            self._broadcast("machine_update", snapshot)
            return snapshot, alert

    def _evaluate_resource_warnings(self, m: dict[str, Any], now: float) -> list[dict[str, Any]]:
        """Check CPU/RAM/Disk thresholds with 5% hysteresis and emit warning alerts."""
        generated: list[dict[str, Any]] = []
        machine_id = m["machine_id"]
        prev_warnings = set(m["warnings"])
        new_warnings: list[str] = []

        def _check(code: str, label: str, val: float, limit: float) -> None:
            is_active = code in prev_warnings
            triggered = val >= limit if not is_active else val >= (limit - 5.0)
            if triggered:
                new_warnings.append(code)
                if not is_active:
                    generated.append(
                        self._add_alert(
                            "warning",
                            code,
                            machine_id,
                            m["lab_room"],
                            f"Máy {machine_id}: {label} cao ({val:.1f}% >= {limit:.0f}%).",
                            now,
                        )
                    )

        _check("CPU_HIGH", "CPU", m["cpu_percent"], self.cpu_warn)
        _check("RAM_HIGH", "RAM", m["ram_percent"], self.ram_warn)
        _check("DISK_HIGH", "Ổ đĩa", m["disk_percent"], self.disk_warn)
        m["warnings"] = new_warnings
        return generated

    def _record_recovery(self, m: dict[str, Any], source_desc: str, now: float) -> list[dict[str, Any]]:
        """Emit RECOVERED alert and detect unstable/flapping network drops."""
        machine_id = m["machine_id"]
        emitted = [
            self._add_alert(
                "success",
                "RECOVERED",
                machine_id,
                m["lab_room"],
                f"Máy {machine_id} đã nhận lại {source_desc} — trực tuyến trở lại.",
                now,
            )
        ]
        events = self._offline_events.get(machine_id)
        if events:
            recent = [ts for ts in events if now - ts <= 180.0]
            self._offline_events[machine_id] = deque(recent, maxlen=10)
            if len(recent) >= 2:
                emitted.append(
                    self._add_alert(
                        "warning",
                        "UNSTABLE_NET",
                        machine_id,
                        m["lab_room"],
                        f"CẢNH BÁO CHẬP CHỜN: Máy {machine_id} đã rớt kết nối {len(recent)} lần trong 3 phút — cần kiểm tra cáp LAN / Wi-Fi.",
                        now,
                    )
                )
        return emitted

    def check_rate_limit(self, bucket: str, client_key: str, limit: int, window_sec: float) -> tuple[bool, int]:
        """Sliding-window rate limiter per client key -> (allowed, retry_after_sec)."""
        now = time.monotonic()
        key = f"{bucket}:{client_key}"
        with self._lock:
            if len(self._rate_buckets) > 2000:
                self._rate_buckets.clear()
            q = self._rate_buckets.setdefault(key, deque())
            while q and (now - q[0]) >= window_sec:
                q.popleft()
            if len(q) >= limit:
                retry_after = max(1, int(window_sec - (now - q[0]) + 0.999))
                return False, retry_after
            q.append(now)
            return True, 0

    def handle_mobile_probe(
        self,
        device_id: str,
        client_ip: str,
        device_label: str = "Mobile Browser",
        seq: int = 1,
        rtt_ms: float | None = None,
        cpu_percent: float | None = None,
        ram_percent: float | None = None,
        disk_percent: float | None = None,
    ) -> dict[str, Any]:
        """Handle live classroom test probe from a phone scanning the QR code."""
        now = time.time()
        clean_id = _sanitize_text(device_id, f"QR-{client_ip.split('.')[-1]}", 32)
        clean_label = _sanitize_text(device_label, "Mobile Browser", 40)
        with self._lock:
            is_new = clean_id not in self.machines
            if is_new:
                qr_machines = [m for m in self.machines.values() if m["lab_room"] == "MOBILE-QR"]
                if len(qr_machines) >= MAX_QR_DEVICES:
                    # Evict oldest OFFLINE (or oldest seen) QR probe so public scanning never exhausts RAM/DB
                    qr_machines.sort(key=lambda item: (0 if item["status"] == "OFFLINE" else 1, item["last_seen_at"]))
                    victim_id = qr_machines[0]["machine_id"]
                    del self.machines[victim_id]
                    self.history.pop(victim_id, None)
                    if self._db is not None:
                        self._db.delete_machine(victim_id)
                    self._broadcast("machine_removed", {"machine_id": victim_id})

            m = self._ensure_machine(clean_id, ip_address=client_ip)
            prev_status = m["status"]
            m["hostname"] = clean_id
            m["lab_room"] = "MOBILE-QR"
            m["ip_address"] = client_ip
            m["os_info"] = clean_label
            m["collector_backend"] = "qr-web-probe"
            m["last_heartbeat_at"] = now
            m["last_seen_at"] = now
            m["status"] = "ONLINE"
            m["connection_state"] = "CONNECTED"
            m["graceful_shutdown"] = False
            m["udp_last_seq"] = max(1, int(seq))
            m["udp_packets_received"] += 1
            if rtt_ms is not None:
                m["udp_rtt_ms"] = round(float(rtt_ms), 2)
            if cpu_percent is not None:
                m["cpu_percent"] = round(max(0.0, min(100.0, float(cpu_percent))), 1)
            if ram_percent is not None:
                m["ram_percent"] = round(max(0.0, min(100.0, float(ram_percent))), 1)
            if disk_percent is not None:
                m["disk_percent"] = round(max(0.0, min(100.0, float(disk_percent))), 1)

            if is_new:
                self._add_alert(
                    "info",
                    "REGISTERED",
                    clean_id,
                    "MOBILE-QR",
                    f"Thiết bị quét QR '{clean_id}' ({client_ip}) đã tham gia kiểm thử.",
                    now,
                )
            elif prev_status == "OFFLINE":
                self._record_recovery(m, f"tín hiệu QR probe (seq={seq})", now)

            self._evaluate_resource_warnings(m, now)
            self.history.setdefault(clean_id, deque(maxlen=HISTORY_RETENTION_PER_MACHINE)).append(
                {
                    "ts": now,
                    "cpu_percent": m["cpu_percent"],
                    "ram_percent": m["ram_percent"],
                    "disk_percent": m["disk_percent"],
                    "net_sent_kbps": 0.0,
                    "net_recv_kbps": 0.0,
                }
            )

            self._persist_machine(m)
            snapshot = self._serialize_machine(m, now)
            self._broadcast("machine_update", snapshot)
            return snapshot

    def report_desk_issue(self, machine_id: str, reporter: str, note: str, client_ip: str) -> dict[str, Any]:
        """Record a manual issue report submitted via desk QR code scan."""
        clean_machine = _sanitize_text(machine_id, "UNKNOWN-PC", 40)
        clean_reporter = _sanitize_text(reporter, client_ip, 30)
        clean_note = _sanitize_text(note, "Báo hỏng / sự cố máy trạm qua QR", 160)
        with self._lock:
            m = self.machines.get(clean_machine)
            room = m["lab_room"] if m else "LAB-DESK-QR"
            return self._add_alert(
                "warning",
                "DESK_ISSUE",
                clean_machine,
                room,
                f"Phản ánh từ {clean_reporter} ({client_ip}): {clean_note}",
            )

    def export_alerts_csv(self) -> bytes:
        """Export incident alerts as UTF-8 BOM CSV for unattended shift review."""
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["ID", "Thoi gian", "Muc do", "Phan loai", "May tram", "Phong lab", "Noi dung", "Da xac nhan"])
        with self._lock:
            items = list(self.alerts)
        items.reverse()
        for a in items:
            ts_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(a["ts"]))
            writer.writerow(
                [
                    a["id"],
                    ts_str,
                    a["severity"],
                    a["category"],
                    a["machine_id"],
                    a["lab_room"],
                    a["message"],
                    "Co" if a["acknowledged"] else "Chua",
                ]
            )
        return buf.getvalue().encode("utf-8-sig")

    def handle_goodbye(
        self,
        payload: dict[str, Any],
        session_id: str,
    ) -> dict[str, Any] | None:
        """Handle graceful TCP GOODBYE from an agent shutting down."""
        now = time.time()
        machine_id = str(payload.get("machine_id") or "")
        if not machine_id:
            return None

        with self._lock:
            m = self.machines.get(machine_id)
            if not m:
                return None
            if m["tcp_session_id"] == session_id:
                m["connection_state"] = "DISCONNECTED"
                m["tcp_session_id"] = None
            m["graceful_shutdown"] = True
            m["status"] = "OFFLINE"
            alert = self._add_alert(
                "info",
                "GOODBYE",
                machine_id,
                m["lab_room"],
                f"Agent trên máy {machine_id} đã ngắt kết nối chủ động (shutdown).",
                now,
            )
            self._persist_machine(m)
            self._broadcast("machine_update", self._serialize_machine(m, now))
            return alert

    def mark_tcp_disconnected(self, machine_id: str | None, session_id: str) -> None:
        """Mark TCP stream disconnected if it still owns the active session."""
        if not machine_id:
            return
        with self._lock:
            m = self.machines.get(machine_id)
            if m and m["tcp_session_id"] == session_id:
                m["connection_state"] = "DISCONNECTED"
                m["tcp_session_id"] = None
                self._broadcast("machine_update", self._serialize_machine(m, time.time()))

    def evaluate_timeouts(
        self,
        delayed_timeout: float,
        offline_timeout: float,
    ) -> list[dict[str, Any]]:
        """Check all machines for stale heartbeats and emit DELAYED / OFFLINE alerts."""
        now = time.time()
        emitted_alerts: list[dict[str, Any]] = []

        with self._lock:
            for machine_id, m in self.machines.items():
                if m["status"] == "OFFLINE":
                    continue
                last_seen = m["last_seen_at"] or 0.0
                elapsed = max(0.0, now - last_seen)

                if elapsed >= offline_timeout:
                    m["status"] = "OFFLINE"
                    m["connection_state"] = "DISCONNECTED"
                    self._offline_events.setdefault(machine_id, deque(maxlen=10)).append(now)

                    is_overloaded = (
                        m["cpu_percent"] >= self.cpu_warn
                        or m["ram_percent"] >= self.ram_warn
                        or m["disk_percent"] >= self.disk_warn
                    )
                    diagnosis = (
                        "nghi treo máy do quá tải trước khi mất kết nối"
                        if is_overloaded
                        else "nghi rớt mạng hoặc mất nguồn đột ngột"
                    )
                    alert = self._add_alert(
                        "critical",
                        "OFFLINE",
                        machine_id,
                        m["lab_room"],
                        f"CẢNH BÁO NGOẠI TUYẾN: Máy {machine_id} ({m['ip_address']}) "
                        f"mất tín hiệu {elapsed:.0f}s | Trước sự cố: CPU {m['cpu_percent']:.0f}%, "
                        f"RAM {m['ram_percent']:.0f}%, Disk {m['disk_percent']:.0f}% ({diagnosis}).",
                        now,
                    )
                    emitted_alerts.append(alert)
                    self._persist_machine(m)
                    self._broadcast("machine_update", self._serialize_machine(m, now))
                elif elapsed >= delayed_timeout and m["status"] == "ONLINE":
                    m["status"] = "DELAYED"
                    alert = self._add_alert(
                        "warning",
                        "DELAYED",
                        machine_id,
                        m["lab_room"],
                        f"Máy {machine_id} phản hồi chậm (không thấy heartbeat {elapsed:.0f}s).",
                        now,
                    )
                    emitted_alerts.append(alert)
                    self._broadcast("machine_update", self._serialize_machine(m, now))

        return emitted_alerts

    # ------------------------------------------------------------------
    # Query & management API helpers
    # ------------------------------------------------------------------

    def _serialize_machine(self, m: dict[str, Any], now: float) -> dict[str, Any]:
        out = dict(m)
        out.pop("tcp_session_id", None)
        last_seen = out.get("last_seen_at") or 0.0
        out["seconds_since_seen"] = round(max(0.0, now - last_seen), 1) if last_seen > 0 else None
        return out

    def list_machines(self) -> list[dict[str, Any]]:
        now = time.time()
        with self._lock:
            items = [self._serialize_machine(m, now) for m in self.machines.values()]
        items.sort(key=lambda x: (x["lab_room"], x["machine_id"]))
        return items

    def get_machine(self, machine_id: str) -> dict[str, Any] | None:
        now = time.time()
        with self._lock:
            m = self.machines.get(machine_id)
            return self._serialize_machine(m, now) if m else None

    def get_machine_history(self, machine_id: str, limit: int = 90) -> list[dict[str, Any]]:
        with self._lock:
            pts = list(self.history.get(machine_id, ()))
        return pts[-max(1, limit):]

    def delete_machine(self, machine_id: str) -> bool:
        with self._lock:
            if machine_id not in self.machines:
                return False
            del self.machines[machine_id]
            self.history.pop(machine_id, None)
            if self._db is not None:
                self._db.delete_machine(machine_id)
            self._broadcast("machine_removed", {"machine_id": machine_id})
            return True

    def list_alerts(self, limit: int = 60) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self.alerts)[-max(1, limit):]
        items.reverse()
        return items

    def acknowledge_alerts(self, alert_id: str | None = None) -> int:
        with self._lock:
            count = 0
            for a in self.alerts:
                if alert_id is None or a["id"] == alert_id:
                    if not a["acknowledged"]:
                        a["acknowledged"] = True
                        count += 1
            if self._db is not None:
                self._db.acknowledge_alerts(alert_id)
            self._broadcast("alerts_acknowledged", {"alert_id": alert_id})
            return count

    def list_packets(self, limit: int = 80) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self.packets)[-max(1, limit):]
        items.reverse()
        return items

    def get_overview(self) -> dict[str, Any]:
        now = time.time()
        with self._lock:
            machines = list(self.machines.values())
            total = len(machines)
            online = sum(1 for m in machines if m["status"] == "ONLINE")
            delayed = sum(1 for m in machines if m["status"] == "DELAYED")
            offline = sum(1 for m in machines if m["status"] == "OFFLINE")
            warned = sum(1 for m in machines if m["warnings"] and m["status"] != "OFFLINE")
            active_machines = [m for m in machines if m["status"] != "OFFLINE"]

            avg_cpu = round(sum(m["cpu_percent"] for m in active_machines) / len(active_machines), 1) if active_machines else 0.0
            avg_ram = round(sum(m["ram_percent"] for m in active_machines) / len(active_machines), 1) if active_machines else 0.0
            avg_disk = round(sum(m["disk_percent"] for m in active_machines) / len(active_machines), 1) if active_machines else 0.0
            unacked_alerts = sum(1 for a in self.alerts if not a["acknowledged"])

            rooms = sorted({m["lab_room"] for m in machines})
            return {
                "server_time": now,
                "uptime_sec": int(max(0.0, now - self.started_at)),
                "total_machines": total,
                "online_count": online,
                "delayed_count": delayed,
                "offline_count": offline,
                "resource_warning_count": warned,
                "unacked_alerts": unacked_alerts,
                "avg_cpu_percent": avg_cpu,
                "avg_ram_percent": avg_ram,
                "avg_disk_percent": avg_disk,
                "rooms": rooms,
                "sse_clients": len(self._subscribers),
                "database": self.get_database_info(),
                "webhook": self.notifier.get_status() if self.notifier else {"enabled": False},
                "stats": dict(self.stats),
            }

