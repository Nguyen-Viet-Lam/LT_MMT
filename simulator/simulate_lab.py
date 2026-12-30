"""Multi-workstation Lab Simulator using real TCP/UDP LabAgent instances.

Allows demonstrating 8-20+ lab workstations from a single computer, including
simulated network cable unplug / crash (abrupt drop), clean shutdown (GOODBYE),
recovery, and CPU/RAM stress spikes.
"""

from __future__ import annotations

import argparse
import random
import sys
import time
from pathlib import Path
from typing import Any

# Allow running directly as `python simulator/simulate_lab.py`
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from agent.agent import LabAgent  # noqa: E402
from common.config import (  # noqa: E402
    DEFAULT_HEARTBEAT_INTERVAL,
    DEFAULT_METRICS_INTERVAL,
    DEFAULT_SERVER_HOST,
    DEFAULT_TCP_PORT,
    DEFAULT_UDP_PORT,
)


class SimulatedMetricsCollector:
    """Generates realistic workstation hardware specs and fluctuating resource telemetry."""

    def __init__(self, index: int, lab_room: str, rng: random.Random) -> None:
        self.index = index
        self.lab_room = lab_room
        self.rng = rng
        self.spike_mode = False

        self.os_info = "Windows 11 Pro" if index % 3 != 0 else "Ubuntu 24.04 LTS"
        self.cpu_cores = 8 if index % 2 == 1 else 16
        self.ram_total_gb = 16.0 if index % 2 == 1 else 32.0
        self.disk_total_gb = 256.0 if index % 3 == 1 else 512.0

        self.cpu = rng.uniform(12.0, 48.0)
        self.ram = rng.uniform(28.0, 62.0)
        self.disk = rng.uniform(35.0, 76.0)
        self.boot_offset = rng.randint(1200, 36000)
        self.started_mono = time.monotonic()

    def get_machine_profile(self, machine_id: str | None = None, lab_room: str = "LAB-A101") -> dict[str, Any]:
        resolved_id = machine_id or f"PC-LAB{self.index:02d}"
        ip_suffix = 100 + self.index
        return {
            "machine_id": resolved_id,
            "hostname": resolved_id.lower(),
            "lab_room": lab_room,
            "ip_address": f"192.168.10.{ip_suffix}",
            "os_info": self.os_info,
            "architecture": "AMD64",
            "cpu_cores": self.cpu_cores,
            "ram_total_gb": self.ram_total_gb,
            "disk_total_gb": self.disk_total_gb,
            "collector_backend": "lab-simulator",
            "agent_version": "1.0.0-sim",
        }

    def collect_metrics(self) -> dict[str, Any]:
        if self.spike_mode:
            self.cpu = min(99.2, max(88.0, self.cpu + self.rng.uniform(-2.0, 5.0)))
            self.ram = min(97.5, max(87.0, self.ram + self.rng.uniform(-1.5, 3.5)))
        else:
            self.cpu = min(78.0, max(5.0, self.cpu + self.rng.uniform(-8.0, 8.0)))
            self.ram = min(76.0, max(20.0, self.ram + self.rng.uniform(-3.0, 3.0)))

        self.disk = min(96.0, max(20.0, self.disk + self.rng.uniform(-0.1, 0.2)))
        cpu_rounded = round(self.cpu, 1)
        ram_rounded = round(self.ram, 1)
        disk_rounded = round(self.disk, 1)

        per_core = [
            round(min(100.0, max(1.0, cpu_rounded + self.rng.uniform(-10.0, 10.0))), 1)
            for _ in range(self.cpu_cores)
        ]
        ram_used = round((ram_rounded / 100.0) * self.ram_total_gb, 2)
        disk_used = round((disk_rounded / 100.0) * self.disk_total_gb, 2)

        mount = "C:\\" if "Windows" in self.os_info else "/"
        fstype = "NTFS" if "Windows" in self.os_info else "ext4"

        return {
            "cpu_percent": cpu_rounded,
            "cpu_per_core": per_core,
            "ram_percent": ram_rounded,
            "ram_used_gb": ram_used,
            "ram_total_gb": self.ram_total_gb,
            "disk_percent": disk_rounded,
            "disk_used_gb": disk_used,
            "disk_total_gb": self.disk_total_gb,
            "disk_mount": mount,
            "disk_partitions": [
                {
                    "mount": mount,
                    "fstype": fstype,
                    "percent": disk_rounded,
                    "used_gb": disk_used,
                    "total_gb": self.disk_total_gb,
                }
            ],
            "net_sent_kbps": round(self.rng.uniform(15.0, 420.0), 1),
            "net_recv_kbps": round(self.rng.uniform(40.0, 1200.0), 1),
            "uptime_sec": int(self.boot_offset + (time.monotonic() - self.started_mono)),
            "process_count": self.rng.randint(85, 195),
            "timestamp": time.time(),
        }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Lab Computer Status Monitor - Multi-Workstation Simulator")
    parser.add_argument("--server", default=DEFAULT_SERVER_HOST, help=f"Server IP/host (default: {DEFAULT_SERVER_HOST})")
    parser.add_argument("--tcp-port", type=int, default=DEFAULT_TCP_PORT, help=f"Server TCP port (default: {DEFAULT_TCP_PORT})")
    parser.add_argument("--udp-port", type=int, default=DEFAULT_UDP_PORT, help=f"Server UDP port (default: {DEFAULT_UDP_PORT})")
    parser.add_argument("--count", type=int, default=8, help="Number of virtual lab workstations (default: 8)")
    parser.add_argument("--room", default="LAB-A101", help="Lab room name (default: LAB-A101)")
    parser.add_argument("--prefix", default="PC-LAB", help="Machine ID prefix (default: PC-LAB)")
    parser.add_argument("--heartbeat-interval", type=float, default=DEFAULT_HEARTBEAT_INTERVAL)
    parser.add_argument("--metrics-interval", type=float, default=DEFAULT_METRICS_INTERVAL)
    parser.add_argument("--non-interactive", action="store_true", help="Run without stdin command prompt")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    rng = random.Random(42)

    agents: dict[str, LabAgent] = {}
    collectors: dict[str, SimulatedMetricsCollector] = {}

    for i in range(1, args.count + 1):
        mid = f"{args.prefix}{i:02d}"
        room = args.room if args.count <= 10 or i <= args.count // 2 else "LAB-A102"
        collector = SimulatedMetricsCollector(i, room, rng)
        agent = LabAgent(
            server_host=args.server,
            tcp_port=args.tcp_port,
            udp_port=args.udp_port,
            machine_id=mid,
            lab_room=room,
            heartbeat_interval=args.heartbeat_interval,
            metrics_interval=args.metrics_interval,
            collector=collector,
            quiet=True,
        )
        collectors[mid] = collector
        agents[mid] = agent
        agent.start()
        time.sleep(0.05)  # Stagger initial connects slightly

    print("=" * 68, flush=True)
    print(f"  LAB SIMULATOR STARTED: {len(agents)} virtual workstations -> {args.server}:{args.tcp_port}/{args.udp_port}", flush=True)
    print("=" * 68, flush=True)
    print("  Interactive commands:", flush=True)
    print("    list              - Show virtual machine states", flush=True)
    print("    drop <ID>         - Abruptly kill machine (simulate unplug/crash -> OFFLINE alert)", flush=True)
    print("    graceful <ID>     - Cleanly stop machine (sends TCP GOODBYE)", flush=True)
    print("    revive <ID>       - Restart a stopped machine (triggers RECOVERED)", flush=True)
    print("    spike <ID>        - Simulate high CPU/RAM load (>88%)", flush=True)
    print("    normal <ID>       - Return machine load to normal", flush=True)
    print("    quit              - Stop all simulated agents and exit", flush=True)
    print("=" * 68, flush=True)

    try:
        if args.non_interactive:
            while True:
                time.sleep(1.0)
        else:
            while True:
                try:
                    raw = input("sim> ").strip()
                except EOFError:
                    break
                if not raw:
                    continue
                parts = raw.split()
                cmd = parts[0].lower()
                target = parts[1].upper() if len(parts) > 1 else ""

                if cmd in ("quit", "exit", "q"):
                    break
                elif cmd == "list":
                    for mid, ag in agents.items():
                        col = collectors[mid]
                        state_str = "RUNNING" if ag.is_running() else "STOPPED"
                        load_str = "SPIKE" if col.spike_mode else "NORMAL"
                        print(f"  {mid:<12} room={ag.lab_room:<10} state={state_str:<8} load={load_str} udp_seq={ag.udp_seq}")
                elif cmd in ("drop", "kill") and target in agents:
                    agents[target].stop(abrupt=True)
                    print(f"  -> Dropped {target} abruptly (no GOODBYE). Server will alert OFFLINE after timeout.")
                elif cmd == "graceful" and target in agents:
                    agents[target].stop(abrupt=False)
                    print(f"  -> Stopped {target} cleanly (sent GOODBYE).")
                elif cmd == "revive" and target in agents:
                    agents[target].start()
                    print(f"  -> Revived {target}.")
                elif cmd == "spike" and target in collectors:
                    collectors[target].spike_mode = True
                    print(f"  -> Enabled CPU/RAM spike on {target}.")
                elif cmd == "normal" and target in collectors:
                    collectors[target].spike_mode = False
                    print(f"  -> Restored normal load on {target}.")
                else:
                    print("  Unknown command or machine ID. Type 'list' to see valid IDs.")
    except KeyboardInterrupt:
        print("\nStopping simulator...", flush=True)
    finally:
        for ag in agents.values():
            if ag.is_running():
                ag.stop(abrupt=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

