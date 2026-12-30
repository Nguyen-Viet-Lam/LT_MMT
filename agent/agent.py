"""Workstation monitoring agent using TCP (metrics) and UDP (heartbeat)."""

from __future__ import annotations

import argparse
import json
import random
import signal
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

# Allow running directly as `python agent/agent.py`
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from agent.metrics import SystemMetricsCollector  # noqa: E402
from common.config import (  # noqa: E402
    DEFAULT_HEARTBEAT_INTERVAL,
    DEFAULT_METRICS_INTERVAL,
    DEFAULT_SERVER_HOST,
    DEFAULT_TCP_PORT,
    DEFAULT_UDP_PORT,
)
from common.protocol import (  # noqa: E402
    MessageType,
    ProtocolError,
    decode_datagram,
    encode_frame,
    recv_frame,
    send_frame,
)


class MetricsProvider(Protocol):
    """Interface implemented by real and simulated metric collectors."""

    def get_machine_profile(self, machine_id: str | None = None, lab_room: str = "LAB-01") -> dict[str, Any]:
        ...

    def collect_metrics(self) -> dict[str, Any]:
        ...


class LabAgent:
    """Workstation agent sending periodic TCP metrics and UDP heartbeats."""

    def __init__(
        self,
        server_host: str = DEFAULT_SERVER_HOST,
        tcp_port: int = DEFAULT_TCP_PORT,
        udp_port: int = DEFAULT_UDP_PORT,
        machine_id: str | None = None,
        lab_room: str = "LAB-A101",
        heartbeat_interval: float = DEFAULT_HEARTBEAT_INTERVAL,
        metrics_interval: float = DEFAULT_METRICS_INTERVAL,
        collector: MetricsProvider | None = None,
        quiet: bool = False,
        auth_token: str | None = None,
        cloud_url: str | None = None,
    ) -> None:
        self.cloud_url = (cloud_url or "").strip().rstrip("/") or None
        self.server_host = (
            (urlsplit(self.cloud_url).hostname or server_host)
            if self.cloud_url
            else server_host
        )
        self.tcp_port = tcp_port
        self.udp_port = udp_port
        self.lab_room = lab_room
        self.heartbeat_interval = max(0.3, float(heartbeat_interval))
        self.metrics_interval = max(0.5, float(metrics_interval))
        self.collector: MetricsProvider = collector or SystemMetricsCollector(target_server_host=self.server_host)
        self.profile = self.collector.get_machine_profile(machine_id=machine_id, lab_room=lab_room)
        self.machine_id: str = self.profile["machine_id"]
        self.quiet = quiet
        self.auth_token = (auth_token or "").strip() or None

        self._stop_event = threading.Event()
        self._abrupt_stop = False
        self._tcp_thread: threading.Thread | None = None
        self._udp_thread: threading.Thread | None = None
        self._tcp_sock_lock = threading.Lock()
        self._tcp_sock: socket.socket | None = None

        self.udp_seq = 0
        self.last_rtt_ms: float | None = None
        self.tcp_connected = False

    def _log(self, tag: str, message: str) -> None:
        if not self.quiet:
            ts = time.strftime("%H:%M:%S")
            print(f"[{ts}] [{self.machine_id}] [{tag}] {message}", flush=True)

    def start(self) -> None:
        """Start telemetry and heartbeat background threads (TCP/UDP or Cloud HTTPS)."""
        if self._tcp_thread and self._tcp_thread.is_alive():
            return
        self._stop_event.clear()
        self._abrupt_stop = False
        metrics_target = self._cloud_metrics_loop if self.cloud_url else self._tcp_loop
        hb_target = self._cloud_heartbeat_loop if self.cloud_url else self._udp_heartbeat_loop
        self._tcp_thread = threading.Thread(target=metrics_target, name=f"AgentMetrics-{self.machine_id}", daemon=True)
        self._udp_thread = threading.Thread(target=hb_target, name=f"AgentHB-{self.machine_id}", daemon=True)
        self._tcp_thread.start()
        self._udp_thread.start()

    def stop(self, timeout: float = 3.0, abrupt: bool = False) -> None:
        """Signal threads to stop. If abrupt=True, skip GOODBYE to simulate crash/unplug."""
        self._abrupt_stop = abrupt
        self._stop_event.set()
        if abrupt:
            with self._tcp_sock_lock:
                sock = self._tcp_sock
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    sock.close()
                except OSError:
                    pass

        if self._tcp_thread:
            self._tcp_thread.join(timeout=timeout)
        if self._udp_thread:
            self._udp_thread.join(timeout=timeout)
        self.tcp_connected = False

    def is_running(self) -> bool:
        """Return True while the agent has not been stopped."""
        return not self._stop_event.is_set()

    def _close_tcp(self) -> None:
        with self._tcp_sock_lock:
            if self._tcp_sock is not None:
                try:
                    self._tcp_sock.close()
                except OSError:
                    pass
                self._tcp_sock = None
        self.tcp_connected = False

    def _tcp_loop(self) -> None:
        backoff = 1.0
        while not self._stop_event.is_set():
            sock: socket.socket | None = None
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(8.0)
                sock.connect((self.server_host, self.tcp_port))
                with self._tcp_sock_lock:
                    self._tcp_sock = sock

                # 1. Send REGISTER frame
                reg_payload = dict(self.profile)
                reg_payload["heartbeat_interval"] = self.heartbeat_interval
                reg_payload["metrics_interval"] = self.metrics_interval
                reg_payload["timestamp"] = time.time()
                if self.auth_token:
                    reg_payload["token"] = self.auth_token
                send_frame(sock, MessageType.REGISTER, reg_payload)

                resp_type, resp_payload, _ = recv_frame(sock)
                if resp_type != MessageType.ACK:
                    raise ProtocolError(f"Expected ACK for REGISTER, got {MessageType.label(resp_type)}")

                self.tcp_connected = True
                backoff = 1.0
                self._log(
                    "TCP",
                    f"Connected & registered to {self.server_host}:{self.tcp_port} "
                    f"(room={self.lab_room}, server_ack={resp_payload.get('message', 'ok')})",
                )

                # 2. Immediately send initial METRICS snapshot, then loop periodically
                while not self._stop_event.is_set():
                    metrics = self.collector.collect_metrics()
                    metrics["machine_id"] = self.machine_id
                    if self.last_rtt_ms is not None:
                        metrics["udp_rtt_ms"] = self.last_rtt_ms

                    bytes_sent = send_frame(sock, MessageType.METRICS, metrics)
                    ack_type, _, _ = recv_frame(sock)
                    if ack_type != MessageType.ACK:
                        raise ProtocolError(f"Expected ACK for METRICS, got {MessageType.label(ack_type)}")

                    self._log(
                        "TCP",
                        f"METRICS sent ({bytes_sent}B) | CPU={metrics['cpu_percent']}% "
                        f"RAM={metrics['ram_percent']}% Disk={metrics['disk_percent']}%",
                    )

                    if self._stop_event.wait(self.metrics_interval):
                        if not self._abrupt_stop:
                            # Graceful shutdown: send GOODBYE frame before closing TCP socket
                            try:
                                send_frame(
                                    sock,
                                    MessageType.GOODBYE,
                                    {
                                        "machine_id": self.machine_id,
                                        "reason": "agent_shutdown",
                                        "timestamp": time.time(),
                                    },
                                )
                                self._log("TCP", "Sent GOODBYE frame before exit")
                            except OSError:
                                pass
                        break

            except (OSError, EOFError, ProtocolError) as exc:
                if not self._stop_event.is_set():
                    wait_sec = backoff + random.uniform(0.0, 0.4)
                    self._log("TCP-WARN", f"Connection error: {exc}. Reconnecting in {wait_sec:.1f}s...")
                    self._close_tcp()
                    if self._stop_event.wait(wait_sec):
                        break
                    backoff = min(10.0, backoff * 1.8)
            finally:
                self._close_tcp()

    def _udp_heartbeat_loop(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(min(1.0, self.heartbeat_interval * 0.8))
        try:
            while not self._stop_event.is_set():
                self.udp_seq += 1
                sent_mono = time.monotonic()
                payload = {
                    "machine_id": self.machine_id,
                    "seq": self.udp_seq,
                    "sent_at": time.time(),
                }
                if self.auth_token:
                    payload["token"] = self.auth_token
                try:
                    datagram = encode_frame(MessageType.HEARTBEAT, payload)
                    sock.sendto(datagram, (self.server_host, self.udp_port))

                    # Wait briefly for optional HEARTBEAT_ACK to measure UDP RTT
                    try:
                        resp_data, _ = sock.recvfrom(4096)
                        resp_type, resp_payload, _ = decode_datagram(resp_data)
                        if resp_type == MessageType.HEARTBEAT_ACK and resp_payload.get("seq") == self.udp_seq:
                            self.last_rtt_ms = round((time.monotonic() - sent_mono) * 1000.0, 2)
                    except (socket.timeout, TimeoutError):
                        pass
                    except (OSError, ProtocolError):
                        pass

                    self._log(
                        "UDP",
                        f"HEARTBEAT seq={self.udp_seq} -> {self.server_host}:{self.udp_port}"
                        + (f" (RTT={self.last_rtt_ms}ms)" if self.last_rtt_ms is not None else ""),
                    )
                except OSError as exc:
                    if not self._stop_event.is_set():
                        self._log("UDP-WARN", f"Failed to send heartbeat: {exc}")

                if self._stop_event.wait(self.heartbeat_interval):
                    break
        finally:
            sock.close()

    def _post_cloud_json(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        assert self.cloud_url is not None
        body_dict = dict(payload)
        headers = {"Content-Type": "application/json"}
        if self.auth_token:
            body_dict["token"] = self.auth_token
            headers["X-Auth-Token"] = self.auth_token
        req = urllib.request.Request(
            f"{self.cloud_url}{path}",
            data=json.dumps(body_dict, ensure_ascii=False).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=8.0) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw) if raw else {}

    def _cloud_metrics_loop(self) -> None:
        backoff = 1.0
        while not self._stop_event.is_set():
            try:
                reg_payload = dict(self.profile)
                reg_payload["heartbeat_interval"] = self.heartbeat_interval
                reg_payload["metrics_interval"] = self.metrics_interval
                reg_payload["timestamp"] = time.time()
                self._post_cloud_json("/api/agent/register", reg_payload)
                self.tcp_connected = True
                backoff = 1.0
                self._log("CLOUD", f"Registered over HTTPS to {self.cloud_url} (room={self.lab_room})")

                while not self._stop_event.is_set():
                    metrics = self.collector.collect_metrics()
                    metrics["machine_id"] = self.machine_id
                    if self.last_rtt_ms is not None:
                        metrics["udp_rtt_ms"] = self.last_rtt_ms
                    self._post_cloud_json("/api/agent/metrics", metrics)
                    self._log(
                        "CLOUD",
                        f"METRICS pushed | CPU={metrics['cpu_percent']}% "
                        f"RAM={metrics['ram_percent']}% Disk={metrics['disk_percent']}%",
                    )
                    if self._stop_event.wait(self.metrics_interval):
                        if not self._abrupt_stop:
                            try:
                                self._post_cloud_json(
                                    "/api/agent/goodbye",
                                    {"machine_id": self.machine_id, "reason": "agent_shutdown", "timestamp": time.time()},
                                )
                            except (OSError, urllib.error.URLError):
                                pass
                        break
            except (OSError, urllib.error.URLError, ValueError) as exc:
                self.tcp_connected = False
                if not self._stop_event.is_set():
                    wait_sec = backoff + random.uniform(0.0, 0.4)
                    self._log("CLOUD-WARN", f"HTTP relay error: {exc}. Reconnecting in {wait_sec:.1f}s...")
                    if self._stop_event.wait(wait_sec):
                        break
                    backoff = min(10.0, backoff * 1.8)

    def _cloud_heartbeat_loop(self) -> None:
        while not self._stop_event.is_set():
            self.udp_seq += 1
            sent_mono = time.monotonic()
            try:
                self._post_cloud_json(
                    "/api/agent/heartbeat",
                    {"machine_id": self.machine_id, "seq": self.udp_seq, "sent_at": time.time()},
                )
                self.last_rtt_ms = round((time.monotonic() - sent_mono) * 1000.0, 2)
                self._log("CLOUD-HB", f"Heartbeat seq={self.udp_seq} (RTT={self.last_rtt_ms}ms)")
            except (OSError, urllib.error.URLError, ValueError) as exc:
                if not self._stop_event.is_set():
                    self._log("CLOUD-WARN", f"Heartbeat failed: {exc}")
            if self._stop_event.wait(self.heartbeat_interval):
                break


def _load_config_file(path: str | None) -> dict[str, Any]:
    if not path:
        return {}
    cfg_path = Path(path)
    if not cfg_path.exists():
        raise FileNotFoundError(f"Config file not found: {cfg_path}")
    with open(cfg_path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError("Agent config file must contain a JSON object")
    return data


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Lab Computer Status Monitor - Workstation Agent")
    parser.add_argument("--config", help="Optional path to JSON config file")
    parser.add_argument("--server", default=None, help=f"Server IP/hostname (default: {DEFAULT_SERVER_HOST})")
    parser.add_argument("--tcp-port", type=int, default=None, help=f"Server TCP port (default: {DEFAULT_TCP_PORT})")
    parser.add_argument("--udp-port", type=int, default=None, help=f"Server UDP port (default: {DEFAULT_UDP_PORT})")
    parser.add_argument("--id", dest="machine_id", default=None, help="Unique workstation ID (default: hostname)")
    parser.add_argument("--room", default=None, help="Lab room label (default: LAB-A101)")
    parser.add_argument(
        "--heartbeat-interval",
        type=float,
        default=None,
        help=f"UDP heartbeat interval in seconds (default: {DEFAULT_HEARTBEAT_INTERVAL})",
    )
    parser.add_argument(
        "--metrics-interval",
        type=float,
        default=None,
        help=f"TCP metrics interval in seconds (default: {DEFAULT_METRICS_INTERVAL})",
    )
    parser.add_argument("--token", default=None, help="Optional shared auth token matching server --token")
    parser.add_argument(
        "--cloud-url",
        default=None,
        help="Optional HTTPS base URL (e.g. https://app.onrender.com) when raw TCP/UDP ports are unavailable on Cloud PaaS",
    )
    parser.add_argument("--quiet", action="store_true", help="Suppress console log lines")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    cfg = _load_config_file(args.config)

    agent = LabAgent(
        server_host=args.server or cfg.get("server_host", DEFAULT_SERVER_HOST),
        tcp_port=args.tcp_port or int(cfg.get("tcp_port", DEFAULT_TCP_PORT)),
        udp_port=args.udp_port or int(cfg.get("udp_port", DEFAULT_UDP_PORT)),
        machine_id=args.machine_id or cfg.get("machine_id"),
        lab_room=args.room or cfg.get("lab_room", "LAB-A101"),
        heartbeat_interval=args.heartbeat_interval or float(cfg.get("heartbeat_interval", DEFAULT_HEARTBEAT_INTERVAL)),
        metrics_interval=args.metrics_interval or float(cfg.get("metrics_interval", DEFAULT_METRICS_INTERVAL)),
        quiet=args.quiet or bool(cfg.get("quiet", False)),
        auth_token=args.token or cfg.get("auth_token"),
        cloud_url=args.cloud_url or cfg.get("cloud_url"),
    )

    transport_desc = (
        f"Cloud HTTPS {agent.cloud_url}"
        if agent.cloud_url
        else f"TCP {agent.server_host}:{agent.tcp_port}, UDP {agent.server_host}:{agent.udp_port}"
    )
    print(f"Starting Lab Monitor Agent '{agent.machine_id}' -> {transport_desc}", flush=True)

    stop_requested = threading.Event()

    def _handle_signal(_signum: int, _frame: Any) -> None:
        stop_requested.set()

    signal.signal(signal.SIGINT, _handle_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_signal)

    agent.start()
    try:
        while not stop_requested.is_set():
            stop_requested.wait(0.5)
    finally:
        print("\nStopping agent cleanly (sending GOODBYE)...", flush=True)
        agent.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
