"""End-to-end integration tests: TCP, UDP, Watchdog Offline/Recovery, PostgreSQL, and HTTP/SSE."""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

from agent.agent import LabAgent
from agent.metrics import SystemMetricsCollector
from common.config import load_env_file
from common.protocol import MessageType, recv_frame, send_frame
from server.db import LabDatabase, is_postgres_url, mask_database_url, normalize_postgres_url
from server.main import _start_demo_agents
from server.network import LabMonitorServer
from server.notifier import WebhookNotifier
from server.storage import MonitorStore
from server.web import WebDashboardRunner


class _PgTestCursor:
    """Test double translating PostgreSQL queries (%s, BIGSERIAL) to an isolated backing store."""

    def __init__(self, inner: sqlite3.Cursor, fail_once_flag: list[bool]) -> None:
        self._inner = inner
        self._fail_once_flag = fail_once_flag

    def execute(self, sql: str, params: tuple[Any, ...] | None = None) -> "_PgTestCursor":
        if self._fail_once_flag and self._fail_once_flag[0]:
            self._fail_once_flag[0] = False
            raise OSError("Simulated dropped PostgreSQL socket")
        translated = sql.replace("BIGSERIAL PRIMARY KEY", "INTEGER PRIMARY KEY AUTOINCREMENT").replace("%s", "?")
        if params is not None:
            self._inner.execute(translated, params)
        else:
            self._inner.execute(translated)
        return self

    def fetchall(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self._inner.fetchall()]

    def fetchone(self) -> dict[str, Any] | None:
        row = self._inner.fetchone()
        return dict(row) if row is not None else None


class _PgTestConnection:
    """Connection test double implementing DB-API methods expected by LabDatabase."""

    def __init__(self, backing_path: Path, fail_once_flag: list[bool]) -> None:
        self._conn = sqlite3.connect(str(backing_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._fail_once_flag = fail_once_flag

    def cursor(self) -> _PgTestCursor:
        return _PgTestCursor(self._conn.cursor(), self._fail_once_flag)

    def commit(self) -> None:
        self._conn.commit()

    def rollback(self) -> None:
        self._conn.rollback()

    def close(self) -> None:
        self._conn.close()


class ControlledCollector:
    """Deterministic metrics provider for testing threshold warnings and real flow."""

    def __init__(self, machine_id: str, cpu: float = 25.0) -> None:
        self.machine_id = machine_id
        self.cpu = cpu

    def get_machine_profile(self, machine_id: str | None = None, lab_room: str = "LAB-TEST") -> dict[str, Any]:
        return {
            "machine_id": machine_id or self.machine_id,
            "hostname": "test-host",
            "lab_room": lab_room,
            "ip_address": "127.0.0.1",
            "os_info": "TestOS 1.0",
            "architecture": "AMD64",
            "cpu_cores": 4,
            "ram_total_gb": 16.0,
            "disk_total_gb": 256.0,
            "collector_backend": "test-double",
            "agent_version": "1.0.0",
        }

    def collect_metrics(self) -> dict[str, Any]:
        return {
            "cpu_percent": self.cpu,
            "cpu_per_core": [self.cpu] * 4,
            "ram_percent": 40.0,
            "ram_used_gb": 6.4,
            "ram_total_gb": 16.0,
            "disk_percent": 50.0,
            "disk_used_gb": 128.0,
            "disk_total_gb": 256.0,
            "disk_mount": "C:\\",
            "disk_partitions": [],
            "net_sent_kbps": 10.0,
            "net_recv_kbps": 20.0,
            "uptime_sec": 300,
            "process_count": 50,
            "timestamp": time.time(),
        }


def _http_json(url: str, method: str = "GET", body: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=4.0) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


class TestEndToEndMonitoring(unittest.TestCase):
    def test_tcp_udp_watchdog_offline_recovery_and_http_api(self) -> None:
        store = MonitorStore(cpu_warn=85.0, ram_warn=85.0, disk_warn=90.0)
        net_server = LabMonitorServer(
            store=store,
            bind_host="127.0.0.1",
            tcp_port=0,
            udp_port=0,
            delayed_timeout=0.7,
            offline_timeout=1.4,
            log_packets=False,
        )
        web_server = WebDashboardRunner(store=store, bind_host="127.0.0.1", http_port=0)

        net_server.start()
        web_server.start()
        base_url = f"http://127.0.0.1:{web_server.http_port}"

        collector = ControlledCollector("PC-TEST-01", cpu=30.0)
        real_agent = LabAgent(
            server_host="127.0.0.1",
            tcp_port=net_server.tcp_port,
            udp_port=net_server.udp_port,
            machine_id="PC-REAL-01",
            lab_room="LAB-A101",
            heartbeat_interval=0.3,
            metrics_interval=0.5,
            collector=SystemMetricsCollector("127.0.0.1"),
            quiet=True,
        )
        test_agent = LabAgent(
            server_host="127.0.0.1",
            tcp_port=net_server.tcp_port,
            udp_port=net_server.udp_port,
            machine_id="PC-TEST-01",
            lab_room="LAB-A101",
            heartbeat_interval=0.3,
            metrics_interval=0.5,
            collector=collector,
            quiet=True,
        )

        try:
            real_agent.start()
            test_agent.start()

            # Wait until both machines report metrics and heartbeats
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                m_real = store.get_machine("PC-REAL-01")
                m_test = store.get_machine("PC-TEST-01")
                if (
                    m_real
                    and m_test
                    and m_real["last_metrics_at"] is not None
                    and m_test["udp_packets_received"] >= 1
                ):
                    break
                time.sleep(0.1)

            status, machines_resp = _http_json(f"{base_url}/api/machines")
            self.assertEqual(status, 200)
            by_id = {m["machine_id"]: m for m in machines_resp["machines"]}
            self.assertIn("PC-REAL-01", by_id)
            self.assertIn("PC-TEST-01", by_id)
            self.assertEqual(by_id["PC-REAL-01"]["status"], "ONLINE")
            self.assertGreater(by_id["PC-REAL-01"]["ram_total_gb"], 0.0)
            self.assertGreater(by_id["PC-REAL-01"]["disk_total_gb"], 0.0)

            # Trigger CPU_HIGH warning
            collector.cpu = 94.5
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                m_test = store.get_machine("PC-TEST-01")
                if m_test and "CPU_HIGH" in m_test["warnings"]:
                    break
                time.sleep(0.1)
            self.assertIn("CPU_HIGH", store.get_machine("PC-TEST-01")["warnings"])  # type: ignore[index]

            # Abruptly stop test_agent -> expect DELAYED then OFFLINE alert
            test_agent.stop(abrupt=True)
            deadline = time.monotonic() + 4.0
            while time.monotonic() < deadline:
                m_test = store.get_machine("PC-TEST-01")
                if m_test and m_test["status"] == "OFFLINE":
                    break
                time.sleep(0.1)
            self.assertEqual(store.get_machine("PC-TEST-01")["status"], "OFFLINE")  # type: ignore[index]

            _, alerts_resp = _http_json(f"{base_url}/api/alerts?limit=20")
            categories = [a["category"] for a in alerts_resp["alerts"]]
            self.assertIn("OFFLINE", categories)
            self.assertIn("CPU_HIGH", categories)

            # Revive test_agent -> expect RECOVERED
            collector.cpu = 22.0
            test_agent.start()
            deadline = time.monotonic() + 4.0
            while time.monotonic() < deadline:
                m_test = store.get_machine("PC-TEST-01")
                if m_test and m_test["status"] == "ONLINE":
                    break
                time.sleep(0.1)
            self.assertEqual(store.get_machine("PC-TEST-01")["status"], "ONLINE")  # type: ignore[index]

            _, alerts_resp = _http_json(f"{base_url}/api/alerts?limit=30")
            self.assertIn("RECOVERED", [a["category"] for a in alerts_resp["alerts"]])

            # Check SSE initial stream delivers init event
            req = urllib.request.Request(f"{base_url}/api/events", method="GET")
            with urllib.request.urlopen(req, timeout=4.0) as sse_resp:
                first_chunk = b""
                for _ in range(5):
                    line = sse_resp.readline()
                    first_chunk += line
                    if line == b"\n":
                        break
                text = first_chunk.decode("utf-8")
                self.assertIn("event: init", text)
                self.assertIn("PC-REAL-01", text)

            # Clean shutdown sends GOODBYE
            real_agent.stop(abrupt=False)
            time.sleep(0.2)
            self.assertEqual(store.get_machine("PC-REAL-01")["status"], "OFFLINE")  # type: ignore[index]

            # Ack alerts & delete machine via HTTP API
            _, ack_resp = _http_json(f"{base_url}/api/alerts/ack", method="POST", body={})
            self.assertGreaterEqual(ack_resp["acknowledged_count"], 1)

            _, del_resp = _http_json(f"{base_url}/api/machines/PC-REAL-01", method="DELETE")
            self.assertTrue(del_resp["deleted"])
            self.assertIsNone(store.get_machine("PC-REAL-01"))

            # Verify dashboard HTML serves cleanly
            with urllib.request.urlopen(f"{base_url}/", timeout=3.0) as html_resp:
                self.assertEqual(html_resp.status, 200)
                self.assertIn("Lab Computer Status Monitor", html_resp.read().decode("utf-8"))

        finally:
            test_agent.stop(abrupt=True)
            real_agent.stop(abrupt=True)
            web_server.stop()
            net_server.stop()
            store.close()

    def test_postgres_persistence_restores_machines_as_offline(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            backing = Path(tmpdir) / "pg_sim.db"
            fail_next = [False]
            dsn = "postgresql://postgres:secret@localhost:5432/lab_monitor"

            db1 = LabDatabase(dsn, connector=lambda _dsn: _PgTestConnection(backing, fail_next))
            store1 = MonitorStore(db=db1)
            store1.handle_register(
                {"machine_id": "PC-DB-01", "lab_room": "LAB-B202", "cpu_cores": 8, "ram_total_gb": 16.0},
                ("192.168.1.50", 51000),
                "sess-1",
            )
            store1.handle_metrics(
                {"machine_id": "PC-DB-01", "cpu_percent": 55.0, "ram_percent": 60.0, "disk_percent": 70.0},
                ("192.168.1.50", 51000),
                "sess-1",
            )
            # Trigger simulated dropped PostgreSQL connection and verify automatic reconnect retry
            fail_next[0] = True
            info = db1.get_info()
            self.assertEqual(info["engine"], "postgresql")
            self.assertEqual(info["counts"]["machines"], 1)
            self.assertEqual(info["counts"]["metrics_history"], 1)
            store1.close()

            db2 = LabDatabase(dsn, connector=lambda _dsn: _PgTestConnection(backing, fail_next))
            store2 = MonitorStore(db=db2)
            try:
                restored = store2.get_machine("PC-DB-01")
                self.assertIsNotNone(restored)
                assert restored is not None
                self.assertEqual(restored["status"], "OFFLINE")
                self.assertEqual(restored["lab_room"], "LAB-B202")
                self.assertEqual(restored["cpu_percent"], 55.0)
                hist = store2.get_machine_history("PC-DB-01")
                self.assertEqual(len(hist), 1)
                self.assertGreaterEqual(store2.acknowledge_alerts(), 1)
                self.assertTrue(store2.delete_machine("PC-DB-01"))
                self.assertEqual(db2.get_info()["counts"]["machines"], 0)
            finally:
                store2.close()

    def test_qr_mobile_probe_webhook_csv_and_token_auth(self) -> None:
        import socket

        received_webhooks: list[dict[str, Any]] = []

        class _HookHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                ln = int(self.headers.get("Content-Length", "0"))
                data = json.loads(self.rfile.read(ln).decode("utf-8"))
                received_webhooks.append(data)
                self.send_response(200)
                self.end_headers()

        hook_srv = HTTPServer(("127.0.0.1", 0), _HookHandler)
        hook_thread = threading.Thread(target=hook_srv.serve_forever, daemon=True)
        hook_thread.start()

        notifier = WebhookNotifier(webhook_url=f"http://127.0.0.1:{hook_srv.server_address[1]}/hook")
        notifier.start()
        store = MonitorStore(notifier=notifier)
        net_server = LabMonitorServer(
            store=store,
            bind_host="127.0.0.1",
            tcp_port=0,
            udp_port=0,
            delayed_timeout=0.5,
            offline_timeout=1.0,
            log_packets=False,
            auth_token="lab-secret-123",
        )
        web_server = WebDashboardRunner(
            store=store,
            bind_host="127.0.0.1",
            http_port=0,
            network_meta={"lan_ips": ["192.168.1.99"], "token_required": True},
        )
        net_server.start()
        web_server.start()
        base_url = f"http://127.0.0.1:{web_server.http_port}"

        try:
            # 1. Verify token enforcement rejects unauthenticated TCP REGISTER
            bad_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            bad_sock.settimeout(3.0)
            bad_sock.connect(("127.0.0.1", net_server.tcp_port))
            send_frame(bad_sock, MessageType.REGISTER, {"machine_id": "ROGUE-PC"})
            resp_type, _, _ = recv_frame(bad_sock)
            bad_sock.close()
            self.assertEqual(resp_type, MessageType.ERROR)
            self.assertIsNone(store.get_machine("ROGUE-PC"))

            # 2. Verify QR SVG & mobile test page + probe check-in + issue report
            with urllib.request.urlopen(f"{base_url}/api/qr.svg", timeout=3.0) as qr_resp:
                self.assertEqual(qr_resp.status, 200)
                svg_text = qr_resp.read().decode("utf-8")
                self.assertIn("<svg", svg_text)

            with urllib.request.urlopen(f"{base_url}/test", timeout=3.0) as test_page:
                self.assertEqual(test_page.status, 200)
                self.assertIn("Trải nghiệm &amp; Kiểm thử qua QR", test_page.read().decode("utf-8"))

            st_p, probe_res = _http_json(
                f"{base_url}/api/probe",
                method="POST",
                body={"device_id": "SV-QR-01", "seq": 1, "rtt_ms": 4.2, "cpu_percent": 96.0, "ram_percent": 90.0},
            )
            self.assertEqual(st_p, 200)
            self.assertEqual(probe_res["machine"]["lab_room"], "MOBILE-QR")
            self.assertIn("CPU_HIGH", probe_res["machine"]["warnings"])

            st_i, issue_res = _http_json(
                f"{base_url}/api/report-issue",
                method="POST",
                body={"machine_id": "PC-LAB02", "reporter": "SV-QR-01", "note": "Mất mạng LAN"},
            )
            self.assertEqual(st_i, 200)
            self.assertEqual(issue_res["alert"]["category"], "DESK_ISSUE")

            # 3. Wait for mobile probe timeout -> OFFLINE alert with pre-crash telemetry triggers webhook!
            deadline = time.monotonic() + 3.5
            while time.monotonic() < deadline:
                if any(w.get("alert", {}).get("category") == "OFFLINE" for w in received_webhooks):
                    break
                time.sleep(0.1)
            offline_hooks = [w for w in received_webhooks if w.get("alert", {}).get("category") == "OFFLINE"]
            self.assertTrue(offline_hooks)
            self.assertIn("Trước sự cố: CPU 96%", offline_hooks[0]["alert"]["message"])

            # 4. Simulate second drop & recovery -> flapping UNSTABLE_NET alert
            _http_json(f"{base_url}/api/probe", method="POST", body={"device_id": "SV-QR-01", "seq": 2})
            deadline2 = time.monotonic() + 3.5
            while time.monotonic() < deadline2:
                m_qr = store.get_machine("SV-QR-01")
                if m_qr and m_qr["status"] == "OFFLINE":
                    break
                time.sleep(0.1)
            _http_json(f"{base_url}/api/probe", method="POST", body={"device_id": "SV-QR-01", "seq": 3})
            cats = [a["category"] for a in store.list_alerts(20)]
            self.assertIn("UNSTABLE_NET", cats)

            # 5. Export alerts CSV
            with urllib.request.urlopen(f"{base_url}/api/alerts/export.csv", timeout=3.0) as csv_resp:
                self.assertEqual(csv_resp.status, 200)
                csv_text = csv_resp.read().decode("utf-8-sig")
                self.assertIn("DESK_ISSUE", csv_text)
                self.assertIn("OFFLINE", csv_text)
                self.assertIn("UNSTABLE_NET", csv_text)
        finally:
            web_server.stop()
            net_server.stop()
            notifier.stop()
            store.close()
            hook_srv.shutdown()
            hook_srv.server_close()

    def test_cloud_agent_http_mode_public_qr_and_demo_agents(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            backing = Path(tmp) / "cloud_pg_sim.db"
            db = LabDatabase(
                "postgresql://postgres:secret@localhost:5432/cloud_lab",
                connector=lambda _dsn: _PgTestConnection(backing, []),
            )
            store = MonitorStore(db=db)
            net_server = LabMonitorServer(
                store=store,
                bind_host="127.0.0.1",
                tcp_port=0,
                udp_port=0,
                delayed_timeout=2.0,
                offline_timeout=4.0,
                log_packets=False,
                auth_token="cloud-secret-42",
            )
            web_server = WebDashboardRunner(
                store=store,
                bind_host="127.0.0.1",
                http_port=0,
                network_meta={
                    "lan_ips": ["192.168.1.50"],
                    "public_url": "https://lab-demo.onrender.com",
                    "token_required": True,
                },
                auth_token="cloud-secret-42",
            )
            net_server.start()
            web_server.start()
            base_url = f"http://127.0.0.1:{web_server.http_port}"
            cloud_agent = LabAgent(
                cloud_url=base_url,
                machine_id="CLOUD-LAPTOP-01",
                lab_room="CLOUD-LAB",
                heartbeat_interval=0.35,
                metrics_interval=0.5,
                collector=ControlledCollector("CLOUD-LAPTOP-01", cpu=41.5),
                quiet=True,
                auth_token="cloud-secret-42",
            )
            demo_agents: list[Any] = []
            try:
                # 1. Verify /api/network-info exposes public_url and PostgreSQL database engine
                st_info, info = _http_json(f"{base_url}/api/network-info")
                self.assertEqual(st_info, 200)
                self.assertEqual(info["public_url"], "https://lab-demo.onrender.com")
                self.assertEqual(info["database"]["engine"], "postgresql")

                # 2. Verify unauthenticated HTTP agent registration gets 401
                req = urllib.request.Request(
                    f"{base_url}/api/agent/register",
                    data=json.dumps({"machine_id": "UNAUTH-PC"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req, timeout=3.0)
                self.assertEqual(ctx.exception.code, 401)
                ctx.exception.close()

                # 3. Verify LabAgent --cloud-url HTTPS ingestion + loopback demo agents
                cloud_agent.start()
                demo_agents = _start_demo_agents(2, net_server.tcp_port, net_server.udp_port, "cloud-secret-42")
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    m_cloud = store.get_machine("CLOUD-LAPTOP-01")
                    m_demo = store.get_machine("CLOUD-PC02")
                    if (
                        m_cloud
                        and m_cloud["status"] == "ONLINE"
                        and m_cloud["tcp_packets_received"] >= 2
                        and m_cloud["udp_packets_received"] >= 1
                        and m_demo
                        and m_demo["status"] == "ONLINE"
                    ):
                        break
                    time.sleep(0.1)

                m_cloud = store.get_machine("CLOUD-LAPTOP-01")
                self.assertIsNotNone(m_cloud)
                self.assertEqual(m_cloud["status"], "ONLINE")
                self.assertAlmostEqual(m_cloud["cpu_percent"], 41.5, places=1)
                self.assertIsNotNone(store.get_machine("CLOUD-PC01"))
                self.assertIsNotNone(store.get_machine("CLOUD-PC02"))

                cloud_agent.stop(abrupt=False)
                m_after_stop = store.get_machine("CLOUD-LAPTOP-01")
                self.assertIsNotNone(m_after_stop)
                self.assertEqual(m_after_stop["status"], "OFFLINE")
                self.assertTrue(m_after_stop["graceful_shutdown"])
            finally:
                for ag in demo_agents:
                    ag.stop(timeout=1.5)
                cloud_agent.stop(timeout=1.5)
                web_server.stop()
                net_server.stop()
                store.close()

    def test_database_helpers_and_env_loader(self) -> None:
        self.assertTrue(is_postgres_url("postgresql://u:p@db.example.com:5432/app"))
        self.assertTrue(is_postgres_url("postgres://u:p@db.example.com:5432/app"))
        self.assertFalse(is_postgres_url("not-a-postgres-url"))
        masked = mask_database_url("postgresql://postgres:SuperSecret123@db.supabase.co:6543/postgres?sslmode=require")
        self.assertNotIn("SuperSecret123", masked)
        self.assertIn("***@", masked)

        normalized = normalize_postgres_url("postgres://u:p@aws-0.pooler.supabase.com:6543/postgres")
        self.assertTrue(normalized.startswith("postgresql://"))
        self.assertIn("sslmode=require", normalized)

        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            env_file.write_text("# comment\nTEST_LAB_ENV_KEY='postgresql://u:p@localhost:5432/db'\n", encoding="utf-8")
            os.environ.pop("TEST_LAB_ENV_KEY", None)
            try:
                load_env_file(env_file)
                self.assertEqual(os.environ.get("TEST_LAB_ENV_KEY"), "postgresql://u:p@localhost:5432/db")
            finally:
                os.environ.pop("TEST_LAB_ENV_KEY", None)

    def test_anti_spam_rate_limiting_and_qr_cap(self) -> None:
        from server.storage import MAX_QR_DEVICES

        store = MonitorStore()
        web_server = WebDashboardRunner(store=store, bind_host="127.0.0.1", http_port=0)
        web_server.start()
        base_url = f"http://127.0.0.1:{web_server.http_port}"
        try:
            # 1. Pre-seed MAX_QR_DEVICES and confirm adding another evicts oldest QR entry cleanly
            for idx in range(MAX_QR_DEVICES):
                store.handle_mobile_probe(f"QR-SEED-{idx:02d}", f"10.0.0.{idx % 250}", seq=1)
            self.assertEqual(len([m for m in store.list_machines() if m["lab_room"] == "MOBILE-QR"]), MAX_QR_DEVICES)

            st_ok, _ = _http_json(f"{base_url}/api/probe", method="POST", body={"device_id": "QR-NEWEST", "seq": 1})
            self.assertEqual(st_ok, 200)
            qr_after = [m for m in store.list_machines() if m["lab_room"] == "MOBILE-QR"]
            self.assertEqual(len(qr_after), MAX_QR_DEVICES)
            self.assertIsNotNone(store.get_machine("QR-NEWEST"))
            self.assertIsNone(store.get_machine("QR-SEED-00"))

            # 2. Report-issue rate limit allows 3 requests in 30s, blocks 4th with HTTP 429
            for i in range(3):
                st, _ = _http_json(
                    f"{base_url}/api/report-issue",
                    method="POST",
                    body={"machine_id": "PC-LAB01", "reporter": "SV", "note": f"Test {i}"},
                )
                self.assertEqual(st, 200)

            spam_req = urllib.request.Request(
                f"{base_url}/api/report-issue",
                data=json.dumps({"machine_id": "PC-LAB01", "note": "Spam!"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(spam_req, timeout=3.0)
            self.assertEqual(ctx.exception.code, 429)
            ctx.exception.close()

            # 3. Probe flood (>6 req in 5s from same IP) also triggers HTTP 429
            got_429 = False
            for i in range(8):
                req_p = urllib.request.Request(
                    f"{base_url}/api/probe",
                    data=json.dumps({"device_id": "QR-FLOOD", "seq": i + 1}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                try:
                    with urllib.request.urlopen(req_p, timeout=3.0) as resp:
                        self.assertEqual(resp.status, 200)
                except urllib.error.HTTPError as err:
                    if err.code == 429:
                        got_429 = True
                    err.close()
                    break
            self.assertTrue(got_429)
        finally:
            web_server.stop()
            store.close()


if __name__ == "__main__":
    unittest.main()

