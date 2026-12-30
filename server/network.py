"""TCP Metrics Server, UDP Heartbeat Server, and Offline Watchdog."""

from __future__ import annotations

import socket
import threading
import time
import uuid
from typing import Any

from common.config import (
    DEFAULT_BIND_HOST,
    DEFAULT_DELAYED_TIMEOUT,
    DEFAULT_OFFLINE_TIMEOUT,
    DEFAULT_TCP_PORT,
    DEFAULT_UDP_PORT,
    WATCHDOG_POLL_INTERVAL,
)
from common.protocol import (
    MessageType,
    ProtocolError,
    decode_datagram,
    encode_frame,
    recv_frame,
    send_frame,
)
from server.storage import MonitorStore


MAX_TCP_CLIENTS = 200


class LabMonitorServer:
    """Multi-threaded TCP + UDP monitoring server with offline watchdog."""

    def __init__(
        self,
        store: MonitorStore,
        bind_host: str = DEFAULT_BIND_HOST,
        tcp_port: int = DEFAULT_TCP_PORT,
        udp_port: int = DEFAULT_UDP_PORT,
        delayed_timeout: float = DEFAULT_DELAYED_TIMEOUT,
        offline_timeout: float = DEFAULT_OFFLINE_TIMEOUT,
        log_packets: bool = True,
        auth_token: str | None = None,
        enable_sockets: bool = True,
    ) -> None:
        self.store = store
        self.bind_host = bind_host
        self.requested_tcp_port = tcp_port
        self.requested_udp_port = udp_port
        self.tcp_port = tcp_port
        self.udp_port = udp_port
        self.delayed_timeout = float(delayed_timeout)
        self.offline_timeout = float(offline_timeout)
        self.log_packets = log_packets
        self.auth_token = (auth_token or "").strip() or None
        self.enable_sockets = enable_sockets

        self._stop_event = threading.Event()
        self._tcp_sock: socket.socket | None = None
        self._udp_sock: socket.socket | None = None
        self._threads: list[threading.Thread] = []
        self._client_socks_lock = threading.Lock()
        self._client_socks: set[socket.socket] = set()

    def _log(self, tag: str, message: str) -> None:
        ts = time.strftime("%H:%M:%S")
        print(f"[{ts}] [{tag}] {message}", flush=True)

    def start(self) -> None:
        """Bind TCP/UDP sockets (unless Cloud HTTP-only) and start listener and watchdog threads."""
        self._stop_event.clear()
        self._threads = [threading.Thread(target=self._watchdog_loop, name="Server-Watchdog", daemon=True)]

        if self.enable_sockets:
            tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            tcp_sock.bind((self.bind_host, self.requested_tcp_port))
            tcp_sock.listen(128)
            tcp_sock.settimeout(0.5)
            self._tcp_sock = tcp_sock
            self.tcp_port = tcp_sock.getsockname()[1]

            udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            udp_sock.bind((self.bind_host, self.requested_udp_port))
            udp_sock.settimeout(0.5)
            self._udp_sock = udp_sock
            self.udp_port = udp_sock.getsockname()[1]

            self._threads.extend(
                [
                    threading.Thread(target=self._tcp_accept_loop, name="Server-TCP-Accept", daemon=True),
                    threading.Thread(target=self._udp_loop, name="Server-UDP-Heartbeat", daemon=True),
                ]
            )

        for t in self._threads:
            t.start()

    def stop(self, timeout: float = 3.0) -> None:
        """Stop all sockets and background worker threads gracefully."""
        self._stop_event.set()

        if self._tcp_sock is not None:
            try:
                self._tcp_sock.close()
            except OSError:
                pass
            self._tcp_sock = None

        if self._udp_sock is not None:
            try:
                self._udp_sock.close()
            except OSError:
                pass
            self._udp_sock = None

        with self._client_socks_lock:
            clients = list(self._client_socks)
        for conn in clients:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                conn.close()
            except OSError:
                pass

        for t in self._threads:
            t.join(timeout=timeout)
        self._threads.clear()

    def _tcp_accept_loop(self) -> None:
        assert self._tcp_sock is not None
        while not self._stop_event.is_set():
            try:
                conn, addr = self._tcp_sock.accept()
            except (socket.timeout, TimeoutError):
                continue
            except OSError:
                if self._stop_event.is_set():
                    break
                continue

            with self._client_socks_lock:
                too_many = len(self._client_socks) >= MAX_TCP_CLIENTS
            if too_many:
                self.store.increment_protocol_error()
                self._log("TCP-LIMIT", f"Rejected TCP connection from {addr[0]}:{addr[1]} (active >= {MAX_TCP_CLIENTS})")
                try:
                    send_frame(conn, MessageType.ERROR, {"status": "error", "message": "Server busy: too many TCP clients"})
                except OSError:
                    pass
                try:
                    conn.close()
                except OSError:
                    pass
                continue

            t = threading.Thread(
                target=self._handle_tcp_client,
                args=(conn, addr),
                name=f"TCP-Client-{addr[0]}:{addr[1]}",
                daemon=True,
            )
            t.start()

    def _handle_tcp_client(self, conn: socket.socket, addr: tuple[str, int]) -> None:
        session_id = str(uuid.uuid4())
        machine_id: str | None = None

        with self._client_socks_lock:
            self._client_socks.add(conn)
        self.store.adjust_tcp_clients(1)

        try:
            conn.settimeout(max(30.0, self.offline_timeout * 2.5))
            while not self._stop_event.is_set():
                msg_type, payload, frame_bytes = recv_frame(conn)
                if "machine_id" in payload and payload["machine_id"]:
                    machine_id = str(payload["machine_id"])
                label_id = machine_id or f"{addr[0]}:{addr[1]}"

                if msg_type == MessageType.REGISTER:
                    if self.auth_token and payload.get("token") != self.auth_token:
                        self.store.increment_protocol_error()
                        send_frame(conn, MessageType.ERROR, {"status": "error", "message": "Invalid auth token"})
                        self._log("AUTH-ERR", f"Rejected TCP REGISTER with invalid token from {addr[0]}:{addr[1]}")
                        break
                    snap, alert = self.store.handle_register(payload, addr, session_id)
                    machine_id = snap["machine_id"]
                    self.store.record_packet(
                        "RX",
                        "TCP",
                        msg_type,
                        machine_id,
                        addr,
                        frame_bytes,
                        f"room={snap['lab_room']} os={snap['os_info']}",
                    )
                    ack_bytes = send_frame(
                        conn,
                        MessageType.ACK,
                        {
                            "status": "ok",
                            "message": "registered",
                            "machine_id": machine_id,
                            "server_time": time.time(),
                            "delayed_timeout": self.delayed_timeout,
                            "offline_timeout": self.offline_timeout,
                        },
                    )
                    self.store.record_packet("TX", "TCP", MessageType.ACK, machine_id, addr, ack_bytes, "REGISTER ACK")
                    if self.log_packets:
                        self._log("TCP", f"REGISTER <- {machine_id} ({addr[0]}:{addr[1]}) [{frame_bytes}B]")
                    if alert and alert["category"] == "RECOVERED":
                        self._log("RECOVERY", alert["message"])

                elif msg_type == MessageType.METRICS:
                    snap, alerts = self.store.handle_metrics(payload, addr, session_id)
                    machine_id = snap["machine_id"]
                    summary = f"CPU={snap['cpu_percent']}% RAM={snap['ram_percent']}% Disk={snap['disk_percent']}%"
                    self.store.record_packet("RX", "TCP", msg_type, machine_id, addr, frame_bytes, summary)
                    ack_bytes = send_frame(
                        conn,
                        MessageType.ACK,
                        {"status": "ok", "message": "metrics_saved", "server_time": time.time()},
                    )
                    self.store.record_packet("TX", "TCP", MessageType.ACK, machine_id, addr, ack_bytes, "METRICS ACK")
                    if self.log_packets:
                        self._log("TCP", f"METRICS  <- {machine_id} | {summary} [{frame_bytes}B]")
                    for a in alerts:
                        tag = "RECOVERY" if a["category"] == "RECOVERED" else "WARN"
                        self._log(tag, a["message"])

                elif msg_type == MessageType.GOODBYE:
                    self.store.record_packet(
                        "RX",
                        "TCP",
                        msg_type,
                        label_id,
                        addr,
                        frame_bytes,
                        str(payload.get("reason", "shutdown")),
                    )
                    alert = self.store.handle_goodbye(payload, session_id)
                    if alert:
                        self._log("TCP", alert["message"])
                    break

                else:
                    self.store.increment_protocol_error()
                    err_bytes = send_frame(
                        conn,
                        MessageType.ERROR,
                        {"status": "error", "message": f"Unexpected TCP message type {MessageType.label(msg_type)}"},
                    )
                    self.store.record_packet("TX", "TCP", MessageType.ERROR, label_id, addr, err_bytes, "Unexpected type")

        except EOFError:
            if self.log_packets and machine_id:
                self._log("TCP", f"Client {machine_id} ({addr[0]}:{addr[1]}) closed TCP stream")
        except ProtocolError as exc:
            self.store.increment_protocol_error()
            self._log("PROTO-ERR", f"TCP framing error from {addr[0]}:{addr[1]}: {exc}")
            try:
                send_frame(conn, MessageType.ERROR, {"status": "error", "message": str(exc)})
            except OSError:
                pass
        except (socket.timeout, TimeoutError):
            if machine_id:
                self._log("TCP-WARN", f"TCP idle timeout for {machine_id} ({addr[0]}:{addr[1]})")
        except OSError:
            pass
        finally:
            self.store.mark_tcp_disconnected(machine_id, session_id)
            self.store.adjust_tcp_clients(-1)
            with self._client_socks_lock:
                self._client_socks.discard(conn)
            try:
                conn.close()
            except OSError:
                pass

    def _udp_loop(self) -> None:
        assert self._udp_sock is not None
        while not self._stop_event.is_set():
            try:
                data, addr = self._udp_sock.recvfrom(4096)
            except (socket.timeout, TimeoutError):
                continue
            except OSError:
                if self._stop_event.is_set():
                    break
                continue

            try:
                msg_type, payload, total_bytes = decode_datagram(data)
            except ProtocolError as exc:
                self.store.increment_protocol_error()
                self._log("PROTO-ERR", f"Invalid UDP datagram from {addr[0]}:{addr[1]}: {exc}")
                continue

            if msg_type != MessageType.HEARTBEAT:
                self.store.increment_protocol_error()
                continue

            if self.auth_token and payload.get("token") != self.auth_token:
                self.store.increment_protocol_error()
                continue

            snap, alert = self.store.handle_heartbeat(payload, addr)
            machine_id = snap["machine_id"]
            seq = int(payload.get("seq", 0))
            self.store.record_packet(
                "RX",
                "UDP",
                msg_type,
                machine_id,
                addr,
                total_bytes,
                f"seq={seq} lost={snap['udp_packets_lost']}",
            )
            if self.log_packets:
                self._log("UDP", f"HEARTBEAT <- {machine_id} ({addr[0]}:{addr[1]}) seq={seq} [{total_bytes}B]")
            if alert:
                self._log("RECOVERY", alert["message"])

            # Send compact HEARTBEAT_ACK so the agent can calculate UDP RTT
            try:
                ack_frame = encode_frame(
                    MessageType.HEARTBEAT_ACK,
                    {"machine_id": machine_id, "seq": seq, "server_time": time.time()},
                )
                self._udp_sock.sendto(ack_frame, addr)
                self.store.record_packet(
                    "TX",
                    "UDP",
                    MessageType.HEARTBEAT_ACK,
                    machine_id,
                    addr,
                    len(ack_frame),
                    f"seq={seq}",
                )
            except OSError:
                pass

    def _watchdog_loop(self) -> None:
        poll_interval = min(WATCHDOG_POLL_INTERVAL, max(0.15, self.offline_timeout / 4.0))
        while not self._stop_event.wait(poll_interval):
            alerts = self.store.evaluate_timeouts(self.delayed_timeout, self.offline_timeout)
            for alert in alerts:
                tag = "ALERT" if alert["category"] == "OFFLINE" else "WARN"
                self._log(tag, alert["message"])

