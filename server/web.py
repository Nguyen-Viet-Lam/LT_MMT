"""HTTP REST API, Server-Sent Events (SSE), and static Web Dashboard server."""

from __future__ import annotations

import hmac
import io
import ipaddress
import json
import queue
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

try:
    import segno  # type: ignore

    HAS_SEGNO = True
except ImportError:
    segno = None
    HAS_SEGNO = False

from common.config import WEB_DIR
from common.protocol import MessageType
from server.storage import MonitorStore

MIME_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
}


class LabHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer configured with shared store and stop event."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        store: MonitorStore,
        web_dir: Path,
        stop_event: threading.Event,
        network_meta: dict[str, Any] | None = None,
        auth_token: str = "",
    ) -> None:
        self.store = store
        self.web_dir = web_dir.resolve()
        self.stop_event = stop_event
        self.network_meta = network_meta or {}
        self.auth_token = auth_token.strip()
        super().__init__(server_address, DashboardRequestHandler)

    def handle_error(self, request: Any, client_address: Any) -> None:
        """Ignore routine client socket disconnects on keep-alive or SSE streams."""
        import sys

        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionAbortedError, ConnectionResetError, BrokenPipeError, TimeoutError, OSError)):
            return
        super().handle_error(request, client_address)


class DashboardRequestHandler(BaseHTTPRequestHandler):
    """Handles static UI assets, JSON API endpoints, and live SSE streams."""

    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress noisy HTTP access logs from mixing with TCP/UDP protocol logs
        return

    def _send_json(self, status: int, payload: Any, extra_headers: dict[str, str] | None = None) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Access-Control-Allow-Origin", "*")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, Any]:
        raw_len = self.headers.get("Content-Length", "0")
        length = int(raw_len) if raw_len.isdigit() else 0
        if length <= 0:
            return {}
        data = self.rfile.read(min(length, 65536))
        try:
            decoded = json.loads(data.decode("utf-8"))
            return decoded if isinstance(decoded, dict) else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {}

    def _send_bytes(self, status: int, content_type: str, data: bytes, extra_headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Access-Control-Allow-Origin", "*")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _client_ip(self) -> str:
        fwd = (self.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
        return fwd or self.client_address[0]

    def _detect_public_url(self) -> str:
        server: LabHTTPServer = self.server  # type: ignore[assignment]
        configured = str(server.network_meta.get("public_url") or "").strip().rstrip("/")
        if configured:
            return configured

        xf_host = (self.headers.get("X-Forwarded-Host") or "").split(",")[0].strip()
        host_header = xf_host or (self.headers.get("Host") or "").strip()
        if not host_header:
            return ""
        xf_proto = (self.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
        hostname = host_header.split(":")[0].strip("[]").lower()
        is_local = hostname in ("127.0.0.1", "localhost", "::1", "0.0.0.0")
        is_raw_ip = False
        try:
            ipaddress.ip_address(hostname)
            is_raw_ip = True
        except ValueError:
            is_raw_ip = False

        if xf_host or xf_proto == "https" or (not is_local and not is_raw_ip):
            proto = xf_proto or "http"
            return f"{proto}://{host_header}".rstrip("/")
        return ""

    def _verify_agent_token(self, body: dict[str, Any]) -> bool:
        server: LabHTTPServer = self.server  # type: ignore[assignment]
        expected = server.auth_token
        if not expected:
            return True
        auth_header = (self.headers.get("Authorization") or "").strip()
        bearer = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else ""
        provided = str(
            body.get("token")
            or body.get("auth_token")
            or self.headers.get("X-Auth-Token")
            or bearer
            or ""
        ).strip()
        return bool(provided) and hmac.compare_digest(provided, expected)

    def _notify_alerts(self, alerts: list[dict[str, Any] | None]) -> None:
        server: LabHTTPServer = self.server  # type: ignore[assignment]
        if server.store.notifier is None:
            return
        for alert in alerts:
            if alert:
                server.store.notifier.enqueue(alert)

    def _serve_qr_svg(self, data_text: str) -> None:
        if HAS_SEGNO and segno is not None:
            qr = segno.make(data_text, error="m")
            buf = io.BytesIO()
            qr.save(buf, kind="svg", scale=7, border=2, dark="#0f172a", light="#ffffff", xmldecl=False)
            self._send_bytes(HTTPStatus.OK, "image/svg+xml; charset=utf-8", buf.getvalue())
            return
        fallback_svg = (
            '<svg xmlns="http://www.w3.org/2000/svg" width="240" height="240" viewBox="0 0 240 240">'
            '<rect width="240" height="240" fill="#fff"/>'
            '<text x="120" y="115" text-anchor="middle" font-size="13" fill="#0f172a">'
            "Cài đặt 'segno' để tạo QR</text></svg>"
        ).encode("utf-8")
        self._send_bytes(HTTPStatus.OK, "image/svg+xml; charset=utf-8", fallback_svg)

    def _serve_static(self, rel_path: str) -> None:
        server: LabHTTPServer = self.server  # type: ignore[assignment]
        clean = "index.html" if rel_path in ("", "/") else rel_path.lstrip("/")
        if clean == "test":
            clean = "test.html"
        target = (server.web_dir / clean).resolve()
        try:
            target.relative_to(server.web_dir)
        except ValueError:
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Forbidden"})
            return

        if not target.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return

        content = target.read_bytes()
        mime = MIME_TYPES.get(target.suffix.lower(), "application/octet-stream")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(content)

    def _serve_sse(self) -> None:
        server: LabHTTPServer = self.server  # type: ignore[assignment]
        store = server.store

        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()

        sub_q = store.subscribe()
        try:
            init_payload = {
                "overview": store.get_overview(),
                "machines": store.list_machines(),
                "alerts": store.list_alerts(60),
                "packets": store.list_packets(80),
            }
            self._write_sse("init", init_payload)
            last_overview_ts = time.monotonic()

            while not server.stop_event.is_set():
                try:
                    event = sub_q.get(timeout=0.5)
                    self._write_sse(event["event"], event["data"])
                except queue.Empty:
                    pass

                now_mono = time.monotonic()
                if now_mono - last_overview_ts >= 1.5:
                    self._write_sse("overview", store.get_overview())
                    last_overview_ts = now_mono
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            pass
        finally:
            store.unsubscribe(sub_q)

    def _write_sse(self, event_name: str, data: Any) -> None:
        serialized = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
        chunk = f"event: {event_name}\ndata: {serialized}\n\n".encode("utf-8")
        self.wfile.write(chunk)
        self.wfile.flush()

    def do_OPTIONS(self) -> None:
        self.send_response(HTTPStatus.NO_CONTENT)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Auth-Token")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        server: LabHTTPServer = self.server  # type: ignore[assignment]
        store = server.store
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path == "/api/events":
            self._serve_sse()
            return
        if path == "/api/overview":
            self._send_json(HTTPStatus.OK, store.get_overview())
            return
        if path == "/api/machines":
            self._send_json(HTTPStatus.OK, {"machines": store.list_machines()})
            return
        if path == "/api/alerts":
            limit = int(qs.get("limit", ["60"])[0])
            self._send_json(HTTPStatus.OK, {"alerts": store.list_alerts(limit)})
            return
        if path == "/api/alerts/export.csv":
            csv_bytes = store.export_alerts_csv()
            self._send_bytes(
                HTTPStatus.OK,
                "text/csv; charset=utf-8",
                csv_bytes,
                {"Content-Disposition": 'attachment; filename="lab_alerts.csv"'},
            )
            return
        if parsed.path == "/api/network-info":
            info = dict(server.network_meta)
            info["http_port"] = server.server_address[1]
            info["public_url"] = self._detect_public_url()
            info["database"] = store.get_database_info()
            info["qr_supported"] = HAS_SEGNO
            info["webhook"] = store.notifier.get_status() if store.notifier else {"enabled": False}
            self._send_json(HTTPStatus.OK, info)
            return
        if parsed.path == "/api/qr.svg":
            public_url = self._detect_public_url()
            if public_url:
                default_url = f"{public_url}/test"
            else:
                lan_ips = server.network_meta.get("lan_ips") or ["127.0.0.1"]
                default_url = f"http://{lan_ips[0]}:{server.server_address[1]}/test"
            target_data = qs.get("data", [default_url])[0] or default_url
            self._serve_qr_svg(target_data)
            return
        if path == "/api/packets":
            limit = int(qs.get("limit", ["80"])[0])
            self._send_json(HTTPStatus.OK, {"packets": store.list_packets(limit)})
            return
        if path.startswith("/api/machines/"):
            rest = path[len("/api/machines/"):].strip("/")
            parts = [unquote(p) for p in rest.split("/") if p]
            if len(parts) == 1:
                machine = store.get_machine(parts[0])
                if not machine:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Machine not found"})
                    return
                self._send_json(
                    HTTPStatus.OK,
                    {"machine": machine, "history": store.get_machine_history(parts[0], 90)},
                )
                return
            if len(parts) == 2 and parts[1] == "history":
                limit = int(qs.get("limit", ["90"])[0])
                if not store.get_machine(parts[0]):
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Machine not found"})
                    return
                self._send_json(
                    HTTPStatus.OK,
                    {"machine_id": parts[0], "history": store.get_machine_history(parts[0], limit)},
                )
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found"})
            return

        if path.startswith("/api/"):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found"})
            return

        self._serve_static(path)

    def do_POST(self) -> None:
        server: LabHTTPServer = self.server  # type: ignore[assignment]
        parsed = urlparse(self.path)
        if parsed.path == "/api/alerts/ack":
            body = self._read_json_body()
            alert_id = body.get("alert_id")
            count = server.store.acknowledge_alerts(str(alert_id) if alert_id else None)
            self._send_json(HTTPStatus.OK, {"acknowledged_count": count})
            return
        if parsed.path == "/api/probe":
            client_ip = self._client_ip()
            allowed, retry_after = server.store.check_rate_limit("probe", client_ip, limit=6, window_sec=5.0)
            if not allowed:
                self._send_json(
                    HTTPStatus.TOO_MANY_REQUESTS,
                    {"error": f"Gửi Heartbeat quá nhanh — vui lòng đợi {retry_after}s."},
                    {"Retry-After": str(retry_after)},
                )
                return
            body = self._read_json_body()
            ua = self.headers.get("User-Agent", "")
            if "iPhone" in ua or "iPad" in ua:
                os_label = "iOS Safari (QR)"
            elif "Android" in ua:
                os_label = "Android Web (QR)"
            else:
                os_label = "Web Browser (QR)"
            device_id = str(body.get("device_id") or f"QR-{client_ip.split('.')[-1]}")
            seq = int(body.get("seq") or 1)
            rtt_ms = body.get("rtt_ms")
            cpu_val = body.get("cpu_percent")
            ram_val = body.get("ram_percent")
            disk_val = body.get("disk_percent")
            snap = server.store.handle_mobile_probe(
                device_id=device_id,
                client_ip=client_ip,
                device_label=os_label,
                seq=seq,
                rtt_ms=float(rtt_ms) if rtt_ms is not None else None,
                cpu_percent=float(cpu_val) if cpu_val is not None else None,
                ram_percent=float(ram_val) if ram_val is not None else None,
                disk_percent=float(disk_val) if disk_val is not None else None,
            )
            server.store.record_packet(
                "RX",
                "HTTP",
                MessageType.HEARTBEAT,
                snap["machine_id"],
                (client_ip, self.client_address[1]),
                len(json.dumps(body)),
                f"QR-probe seq={seq} CPU={snap['cpu_percent']}%",
            )
            self._send_json(HTTPStatus.OK, {"status": "ok", "machine": snap, "server_time": time.time()})
            return
        if parsed.path in (
            "/api/agent/register",
            "/api/agent/metrics",
            "/api/agent/heartbeat",
            "/api/agent/goodbye",
        ):
            body = self._read_json_body()
            if not self._verify_agent_token(body):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Unauthorized: invalid agent token"})
                return
            client_ip = self._client_ip()
            peer = (client_ip, self.client_address[1])
            machine_id = str(body.get("machine_id") or body.get("hostname") or client_ip)
            session_id = f"http:{machine_id}"
            payload_size = len(json.dumps(body, ensure_ascii=False).encode("utf-8"))

            if parsed.path == "/api/agent/register":
                snap, alert = server.store.handle_register(body, peer, session_id)
                server.store.record_packet(
                    "RX", "HTTP", MessageType.REGISTER, snap["machine_id"], peer, payload_size, "Cloud HTTP REGISTER"
                )
                self._notify_alerts([alert])
                self._send_json(HTTPStatus.OK, {"status": "ok", "type": "ACK", "message": "registered_http"})
                return
            if parsed.path == "/api/agent/metrics":
                snap, alerts = server.store.handle_metrics(body, peer, session_id)
                server.store.record_packet(
                    "RX",
                    "HTTP",
                    MessageType.METRICS,
                    snap["machine_id"],
                    peer,
                    payload_size,
                    f"Cloud CPU={snap['cpu_percent']}% RAM={snap['ram_percent']}% Disk={snap['disk_percent']}%",
                )
                self._notify_alerts(alerts)
                self._send_json(HTTPStatus.OK, {"status": "ok", "type": "ACK", "server_time": time.time()})
                return
            if parsed.path == "/api/agent/heartbeat":
                snap, alert = server.store.handle_heartbeat(body, peer)
                server.store.record_packet(
                    "RX",
                    "HTTP",
                    MessageType.HEARTBEAT,
                    snap["machine_id"],
                    peer,
                    payload_size,
                    f"Cloud seq={body.get('seq', 0)}",
                )
                self._notify_alerts([alert])
                self._send_json(
                    HTTPStatus.OK,
                    {"status": "ok", "type": "HEARTBEAT_ACK", "seq": body.get("seq", 0), "server_time": time.time()},
                )
                return
            alert = server.store.handle_goodbye(body, session_id)
            server.store.record_packet("RX", "HTTP", MessageType.GOODBYE, machine_id, peer, payload_size, "Cloud GOODBYE")
            self._notify_alerts([alert])
            self._send_json(HTTPStatus.OK, {"status": "ok", "type": "ACK"})
            return
        if parsed.path == "/api/report-issue":
            client_ip = self._client_ip()
            allowed, retry_after = server.store.check_rate_limit("report_issue", client_ip, limit=3, window_sec=30.0)
            if not allowed:
                self._send_json(
                    HTTPStatus.TOO_MANY_REQUESTS,
                    {"error": f"Bạn báo sự cố quá liên tục — vui lòng đợi {retry_after}s để tránh spam cảnh báo."},
                    {"Retry-After": str(retry_after)},
                )
                return
            body = self._read_json_body()
            alert = server.store.report_desk_issue(
                machine_id=str(body.get("machine_id") or "PC-LAB01"),
                reporter=str(body.get("reporter") or "Sinh viên"),
                note=str(body.get("note") or "Báo sự cố thiết bị qua QR"),
                client_ip=client_ip,
            )
            self._send_json(HTTPStatus.OK, {"status": "ok", "alert": alert})
            return
        if parsed.path == "/api/settings/webhook":
            body = self._read_json_body()
            url = str(body.get("webhook_url") or "")
            if server.store.notifier is not None:
                server.store.notifier.set_webhook_url(url)
                if body.get("test") and url.strip():
                    server.store.notifier.enqueue(
                        {
                            "id": "test-hook",
                            "ts": time.time(),
                            "severity": "info",
                            "category": "OFFLINE",
                            "machine_id": "TEST-WEBHOOK",
                            "lab_room": "LAB-A101",
                            "message": "Kiểm tra kết nối Webhook cảnh báo ngoài giờ từ Lab Monitor Server.",
                            "acknowledged": False,
                        }
                    )
                self._send_json(HTTPStatus.OK, {"status": "ok", "webhook": server.store.notifier.get_status()})
            else:
                self._send_json(HTTPStatus.OK, {"status": "ok", "webhook": {"enabled": False}})
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found"})

    def do_DELETE(self) -> None:
        server: LabHTTPServer = self.server  # type: ignore[assignment]
        parsed = urlparse(self.path)
        if parsed.path.startswith("/api/machines/"):
            machine_id = unquote(parsed.path[len("/api/machines/"):].strip("/"))
            if not machine_id or "/" in machine_id:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid machine_id"})
                return
            deleted = server.store.delete_machine(machine_id)
            if not deleted:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Machine not found"})
                return
            self._send_json(HTTPStatus.OK, {"deleted": True, "machine_id": machine_id})
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found"})


class WebDashboardRunner:
    """Lifecycle wrapper around LabHTTPServer."""

    def __init__(
        self,
        store: MonitorStore,
        bind_host: str = "0.0.0.0",
        http_port: int = 8080,
        web_dir: Path = WEB_DIR,
        network_meta: dict[str, Any] | None = None,
        auth_token: str = "",
    ) -> None:
        self.store = store
        self.bind_host = bind_host
        self.requested_port = http_port
        self.http_port = http_port
        self.web_dir = web_dir
        self.network_meta = network_meta or {}
        self.auth_token = auth_token.strip()
        self._stop_event = threading.Event()
        self._httpd: LabHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._stop_event.clear()
        self._httpd = LabHTTPServer(
            (self.bind_host, self.requested_port),
            self.store,
            self.web_dir,
            self._stop_event,
            network_meta=self.network_meta,
            auth_token=self.auth_token,
        )
        self.http_port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, name="Server-HTTP-Web", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 3.0) -> None:
        self._stop_event.set()
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=timeout)
            self._thread = None
