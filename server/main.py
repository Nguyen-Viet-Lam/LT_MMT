"""Main entrypoint for Lab Computer Status Monitor Server."""

from __future__ import annotations

import argparse
import os
import random
import signal
import socket
import sys
import threading
from pathlib import Path
from typing import Any

# Allow running directly as `python server/main.py`
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from common.config import (  # noqa: E402
    CPU_WARN_THRESHOLD,
    DEFAULT_BIND_HOST,
    DEFAULT_DELAYED_TIMEOUT,
    DEFAULT_HTTP_PORT,
    DEFAULT_OFFLINE_TIMEOUT,
    DEFAULT_TCP_PORT,
    DEFAULT_UDP_PORT,
    DISK_WARN_THRESHOLD,
    RAM_WARN_THRESHOLD,
    load_env_file,
)
from server.network import LabMonitorServer  # noqa: E402
from server.notifier import WebhookNotifier  # noqa: E402
from server.storage import MonitorStore  # noqa: E402
from server.web import WebDashboardRunner  # noqa: E402


def _detect_lan_ip() -> str:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


def _list_lan_ips() -> list[str]:
    """Return sorted distinct non-loopback IPv4 addresses on this host."""
    ips: list[str] = []
    primary = _detect_lan_ip()
    if primary and primary != "127.0.0.1":
        ips.append(primary)
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip and not ip.startswith("127.") and ip not in ips:
                ips.append(ip)
    except OSError:
        pass
    return ips or ["127.0.0.1"]


def _start_demo_agents(
    count: int,
    tcp_port: int,
    udp_port: int,
    auth_token: str,
    cloud_url: str | None = None,
) -> list[Any]:
    """Start local virtual demo agents (used on 24/7 Cloud showcases)."""
    if count <= 0:
        return []
    from agent.agent import LabAgent
    from simulator.simulate_lab import SimulatedMetricsCollector

    rng = random.Random(2026)
    rooms = ["LAB-A101", "LAB-A102"]
    agents: list[LabAgent] = []
    for i in range(1, count + 1):
        room = rooms[(i - 1) % len(rooms)]
        machine_id = f"CLOUD-PC{i:02d}"
        collector = SimulatedMetricsCollector(i, room, rng)
        agent = LabAgent(
            server_host="127.0.0.1",
            tcp_port=tcp_port,
            udp_port=udp_port,
            machine_id=machine_id,
            lab_room=room,
            heartbeat_interval=2.0,
            metrics_interval=4.0,
            collector=collector,
            quiet=True,
            auth_token=auth_token or None,
            cloud_url=cloud_url,
        )
        agent.start()
        agents.append(agent)
    return agents


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    load_env_file()
    parser = argparse.ArgumentParser(description="Lab Computer Status Monitor - Server")
    parser.add_argument(
        "--bind",
        default=os.environ.get("BIND_HOST", DEFAULT_BIND_HOST),
        help=f"Bind IP address (default: {DEFAULT_BIND_HOST})",
    )
    parser.add_argument(
        "--tcp-port",
        type=int,
        default=_env_int("TCP_PORT", DEFAULT_TCP_PORT),
        help=f"TCP port (default: {DEFAULT_TCP_PORT})",
    )
    parser.add_argument(
        "--udp-port",
        type=int,
        default=_env_int("UDP_PORT", DEFAULT_UDP_PORT),
        help=f"UDP port (default: {DEFAULT_UDP_PORT})",
    )
    parser.add_argument(
        "--http-port",
        type=int,
        default=_env_int("PORT", _env_int("HTTP_PORT", DEFAULT_HTTP_PORT)),
        help=f"Web UI port (default env PORT/HTTP_PORT or {DEFAULT_HTTP_PORT})",
    )
    parser.add_argument(
        "--delayed-timeout",
        type=float,
        default=DEFAULT_DELAYED_TIMEOUT,
        help=f"Seconds without heartbeat before DELAYED warning (default: {DEFAULT_DELAYED_TIMEOUT})",
    )
    parser.add_argument(
        "--offline-timeout",
        type=float,
        default=DEFAULT_OFFLINE_TIMEOUT,
        help=f"Seconds without heartbeat before OFFLINE alert (default: {DEFAULT_OFFLINE_TIMEOUT})",
    )
    parser.add_argument("--cpu-warn", type=float, default=CPU_WARN_THRESHOLD, help="CPU warning threshold %%")
    parser.add_argument("--ram-warn", type=float, default=RAM_WARN_THRESHOLD, help="RAM warning threshold %%")
    parser.add_argument("--disk-warn", type=float, default=DISK_WARN_THRESHOLD, help="Disk warning threshold %%")
    parser.add_argument(
        "--database-url",
        default=os.environ.get("DATABASE_URL", ""),
        help="PostgreSQL DSN (local PostgreSQL / Supabase / Neon / Render)",
    )
    parser.add_argument(
        "--public-url",
        default=os.environ.get("PUBLIC_URL") or os.environ.get("RENDER_EXTERNAL_URL", ""),
        help="Optional public HTTPS URL used for QR code generation (e.g. https://app.onrender.com)",
    )
    parser.add_argument(
        "--demo-agents",
        type=int,
        default=_env_int("DEMO_AGENTS", 0),
        help="Optional count of built-in loopback demo agents for 24/7 Cloud showcase (default: 0)",
    )
    parser.add_argument("--webhook-url", default=os.environ.get("WEBHOOK_URL", ""), help="Optional Discord/HTTP webhook URL for unattended alerts")
    parser.add_argument("--token", default=os.environ.get("AUTH_TOKEN", ""), help="Optional shared auth token required from agents")
    parser.add_argument("--quiet-packets", action="store_true", help="Only print alerts/lifecycle logs, hide periodic packets")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    load_env_file()
    args = parse_args(argv)
    database_url = (args.database_url or "").strip() or None
    public_url = (args.public_url or "").strip().rstrip("/")
    lan_ips = _list_lan_ips()
    lan_ip = lan_ips[0]

    notifier = WebhookNotifier(webhook_url=args.webhook_url)
    notifier.start()

    store = MonitorStore(
        database_url=database_url,
        cpu_warn=args.cpu_warn,
        ram_warn=args.ram_warn,
        disk_warn=args.disk_warn,
        notifier=notifier,
    )
    is_cloud_paas = bool(
        os.environ.get("RENDER")
        or os.environ.get("RENDER_EXTERNAL_URL")
        or os.environ.get("DYNO")
    )
    socket_bind_host = "127.0.0.1" if (is_cloud_paas and args.bind == DEFAULT_BIND_HOST) else args.bind

    network_meta: dict[str, Any] = {
        "lan_ips": lan_ips,
        "public_url": public_url,
        "tcp_port": args.tcp_port,
        "udp_port": args.udp_port,
        "delayed_timeout": args.delayed_timeout,
        "offline_timeout": args.offline_timeout,
        "token_required": bool(args.token.strip()),
    }
    web_server = WebDashboardRunner(
        store=store,
        bind_host=args.bind,
        http_port=args.http_port,
        network_meta=network_meta,
        auth_token=args.token,
    )
    # Bind HTTP server first so Cloud PaaS port scanners (e.g. Render) always lock onto PORT.
    web_server.start()

    net_server = LabMonitorServer(
        store=store,
        bind_host=socket_bind_host,
        tcp_port=args.tcp_port,
        udp_port=args.udp_port,
        delayed_timeout=args.delayed_timeout,
        offline_timeout=args.offline_timeout,
        log_packets=not args.quiet_packets,
        auth_token=args.token,
        enable_sockets=not is_cloud_paas,
    )
    net_server.start()
    network_meta["tcp_port"] = net_server.tcp_port
    network_meta["udp_port"] = net_server.udp_port

    demo_cloud_url = f"http://127.0.0.1:{web_server.http_port}" if is_cloud_paas else None
    demo_agents = _start_demo_agents(
        args.demo_agents,
        net_server.tcp_port,
        net_server.udp_port,
        args.token,
        cloud_url=demo_cloud_url,
    )
    db_info = store.get_database_info()

    print("=" * 68, flush=True)
    print("  LAB COMPUTER STATUS MONITOR SERVER (LMP v1)", flush=True)
    print("=" * 68, flush=True)
    print(f"  TCP Metrics Listener  : {args.bind}:{net_server.tcp_port}", flush=True)
    print(f"  UDP Heartbeat Listener: {args.bind}:{net_server.udp_port}", flush=True)
    print(f"  Web Dashboard (Local) : http://127.0.0.1:{web_server.http_port}", flush=True)
    if public_url:
        print(f"  Public / QR URL       : {public_url}/test", flush=True)
    for idx, ip in enumerate(lan_ips):
        label = "Web Dashboard (LAN)  " if idx == 0 else "Web Dashboard (Alt)  "
        print(f"  {label} : http://{ip}:{web_server.http_port}", flush=True)
    print(f"  Agent LAN Command     : python -m agent.agent --server {lan_ip} --id PC-02", flush=True)
    print(f"  Watchdog Timeouts     : DELAYED={args.delayed_timeout}s | OFFLINE={args.offline_timeout}s", flush=True)
    print(f"  Database              : {db_info['engine'].upper()} ({db_info['target']})", flush=True)
    if demo_agents:
        print(f"  Demo Agents           : {len(demo_agents)} loopback TCP/UDP machines running", flush=True)
    print("-" * 68, flush=True)
    print("  Press Ctrl+C to stop server.", flush=True)
    print("=" * 68, flush=True)

    stop_requested = threading.Event()

    def _handle_signal(_signum: int, _frame: Any) -> None:
        stop_requested.set()

    signal.signal(signal.SIGINT, _handle_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_signal)

    try:
        while not stop_requested.is_set():
            stop_requested.wait(0.5)
    finally:
        print("\nShutting down server...", flush=True)
        for ag in demo_agents:
            ag.stop(timeout=1.5)
        web_server.stop()
        net_server.stop()
        notifier.stop()
        store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

