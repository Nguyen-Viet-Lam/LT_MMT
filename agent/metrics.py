"""System hardware and OS metrics collector for Lab Computer Status Monitor."""

from __future__ import annotations

import ctypes
import os
import platform
import shutil
import socket
import time
from typing import Any

try:
    import psutil  # type: ignore

    HAS_PSUTIL = True
except ImportError:
    psutil = None
    HAS_PSUTIL = False


def get_local_ip(target_host: str = "8.8.8.8", target_port: int = 80) -> str:
    """Determine the local outbound IPv4 address using a UDP socket route lookup."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect((target_host, target_port))
        return sock.getsockname()[0]
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return "127.0.0.1"
    finally:
        sock.close()


def _fallback_ram_stats() -> tuple[float, float, float]:
    """Read RAM usage without psutil on Windows or Linux."""
    system = platform.system()
    if system == "Windows":
        class MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        stat = MEMORYSTATUSEX()
        stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):  # type: ignore[attr-defined]
            total_gb = round(stat.ullTotalPhys / (1024**3), 2)
            used_gb = round((stat.ullTotalPhys - stat.ullAvailPhys) / (1024**3), 2)
            percent = float(stat.dwMemoryLoad)
            return percent, used_gb, total_gb

    if os.path.exists("/proc/meminfo"):
        info: dict[str, int] = {}
        with open("/proc/meminfo", "r", encoding="utf-8") as fh:
            for line in fh:
                parts = line.split(":")
                if len(parts) == 2:
                    val = parts[1].strip().split()[0]
                    if val.isdigit():
                        info[parts[0].strip()] = int(val)
        total_kb = info.get("MemTotal", 0)
        avail_kb = info.get("MemAvailable", info.get("MemFree", 0))
        if total_kb > 0:
            used_kb = max(0, total_kb - avail_kb)
            total_gb = round(total_kb / (1024**2), 2)
            used_gb = round(used_kb / (1024**2), 2)
            percent = round((used_kb / total_kb) * 100.0, 1)
            return percent, used_gb, total_gb

    return 0.0, 0.0, 0.0


def _read_cpu_times() -> tuple[int, int] | None:
    """Return (idle_ticks, total_ticks) without psutil on Windows or Linux."""
    system = platform.system()
    if system == "Windows":
        class FILETIME(ctypes.Structure):
            _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]

        idle_ft, kernel_ft, user_ft = FILETIME(), FILETIME(), FILETIME()
        if ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(idle_ft), ctypes.byref(kernel_ft), ctypes.byref(user_ft)):  # type: ignore[attr-defined]
            idle = (idle_ft.dwHighDateTime << 32) | idle_ft.dwLowDateTime
            kernel = (kernel_ft.dwHighDateTime << 32) | kernel_ft.dwLowDateTime
            user = (user_ft.dwHighDateTime << 32) | user_ft.dwLowDateTime
            return idle, kernel + user
    elif os.path.exists("/proc/stat"):
        with open("/proc/stat", "r", encoding="utf-8") as fh:
            first = fh.readline().split()
            if first and first[0] == "cpu":
                vals = [int(v) for v in first[1:]]
                idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
                return idle, sum(vals)
    return None


def _fallback_uptime_sec() -> int:
    """Return OS uptime in seconds without psutil."""
    system = platform.system()
    if system == "Windows":
        try:
            ms = ctypes.windll.kernel32.GetTickCount64()  # type: ignore[attr-defined]
            return int(ms // 1000)
        except AttributeError:
            return 0
    if os.path.exists("/proc/uptime"):
        try:
            with open("/proc/uptime", "r", encoding="utf-8") as fh:
                return int(float(fh.read().split()[0]))
        except (OSError, ValueError):
            return 0
    return 0


def _primary_disk_path() -> str:
    """Return the root filesystem path for the current OS."""
    if platform.system() == "Windows":
        return os.environ.get("SystemDrive", "C:") + "\\"
    return "/"


class SystemMetricsCollector:
    """Collects CPU, RAM, disk, network I/O, and uptime metrics from the host."""

    def __init__(self, target_server_host: str = "8.8.8.8") -> None:
        self.target_server_host = target_server_host
        self._last_net_io = psutil.net_io_counters() if HAS_PSUTIL else None
        self._last_net_time = time.monotonic()
        self._last_cpu_times = None if HAS_PSUTIL else _read_cpu_times()
        if HAS_PSUTIL:
            # Prime psutil CPU percentage delta calculation
            psutil.cpu_percent(interval=None, percpu=True)

    def get_machine_profile(self, machine_id: str | None = None, lab_room: str = "LAB-01") -> dict[str, Any]:
        """Collect static workstation metadata for TCP REGISTER."""
        hostname = socket.gethostname()
        resolved_id = (machine_id or hostname).strip()
        ip_address = get_local_ip(self.target_server_host if self.target_server_host != "127.0.0.1" else "8.8.8.8")

        if HAS_PSUTIL:
            cpu_cores = psutil.cpu_count(logical=True) or os.cpu_count() or 1
            ram_total_gb = round(psutil.virtual_memory().total / (1024**3), 2)
            disk_total_gb = round(psutil.disk_usage(_primary_disk_path()).total / (1024**3), 2)
        else:
            cpu_cores = os.cpu_count() or 1
            _, _, ram_total_gb = _fallback_ram_stats()
            disk_total_gb = round(shutil.disk_usage(_primary_disk_path()).total / (1024**3), 2)

        return {
            "machine_id": resolved_id,
            "hostname": hostname,
            "lab_room": lab_room,
            "ip_address": ip_address,
            "os_info": f"{platform.system()} {platform.release()}",
            "architecture": platform.machine(),
            "cpu_cores": cpu_cores,
            "ram_total_gb": ram_total_gb,
            "disk_total_gb": disk_total_gb,
            "collector_backend": "psutil" if HAS_PSUTIL else "stdlib-fallback",
            "agent_version": "1.0.0",
        }

    def collect_metrics(self) -> dict[str, Any]:
        """Collect current CPU, RAM, disk, network rate, and process metrics."""
        now_wall = time.time()
        now_mono = time.monotonic()

        if HAS_PSUTIL:
            per_core = [round(v, 1) for v in psutil.cpu_percent(interval=None, percpu=True)]
            cpu_percent = round(sum(per_core) / len(per_core), 1) if per_core else round(psutil.cpu_percent(interval=None), 1)

            mem = psutil.virtual_memory()
            ram_percent = round(mem.percent, 1)
            ram_used_gb = round(mem.used / (1024**3), 2)
            ram_total_gb = round(mem.total / (1024**3), 2)

            primary_path = _primary_disk_path()
            primary_disk = psutil.disk_usage(primary_path)
            disk_percent = round(primary_disk.percent, 1)
            disk_used_gb = round(primary_disk.used / (1024**3), 2)
            disk_total_gb = round(primary_disk.total / (1024**3), 2)

            partitions: list[dict[str, Any]] = []
            seen_mounts: set[str] = set()
            for part in psutil.disk_partitions(all=False):
                if part.mountpoint in seen_mounts:
                    continue
                if "cdrom" in part.opts.lower() or not part.fstype:
                    continue
                try:
                    usage = psutil.disk_usage(part.mountpoint)
                except OSError:
                    continue
                seen_mounts.add(part.mountpoint)
                partitions.append(
                    {
                        "mount": part.mountpoint,
                        "fstype": part.fstype,
                        "percent": round(usage.percent, 1),
                        "used_gb": round(usage.used / (1024**3), 2),
                        "total_gb": round(usage.total / (1024**3), 2),
                    }
                )

            net_io = psutil.net_io_counters()
            elapsed = max(0.1, now_mono - self._last_net_time)
            if self._last_net_io is not None and net_io is not None:
                sent_kbps = round(((net_io.bytes_sent - self._last_net_io.bytes_sent) * 8.0 / 1000.0) / elapsed, 1)
                recv_kbps = round(((net_io.bytes_recv - self._last_net_io.bytes_recv) * 8.0 / 1000.0) / elapsed, 1)
            else:
                sent_kbps, recv_kbps = 0.0, 0.0
            self._last_net_io = net_io
            self._last_net_time = now_mono

            uptime_sec = int(max(0.0, now_wall - psutil.boot_time()))
            process_count = len(psutil.pids())
        else:
            per_core = []
            cpu_percent = 0.0
            cur_cpu = _read_cpu_times()
            if cur_cpu is not None and self._last_cpu_times is not None:
                idle_delta = cur_cpu[0] - self._last_cpu_times[0]
                total_delta = cur_cpu[1] - self._last_cpu_times[1]
                if total_delta > 0:
                    cpu_percent = round(max(0.0, min(100.0, (1.0 - idle_delta / total_delta) * 100.0)), 1)
            self._last_cpu_times = cur_cpu
            ram_percent, ram_used_gb, ram_total_gb = _fallback_ram_stats()
            primary_path = _primary_disk_path()
            usage = shutil.disk_usage(primary_path)
            disk_total_gb = round(usage.total / (1024**3), 2)
            disk_used_gb = round(usage.used / (1024**3), 2)
            disk_percent = round((usage.used / usage.total) * 100.0, 1) if usage.total else 0.0
            partitions = [
                {
                    "mount": primary_path,
                    "fstype": "unknown",
                    "percent": disk_percent,
                    "used_gb": disk_used_gb,
                    "total_gb": disk_total_gb,
                }
            ]
            sent_kbps, recv_kbps = 0.0, 0.0
            uptime_sec = _fallback_uptime_sec()
            process_count = 0

        return {
            "cpu_percent": cpu_percent,
            "cpu_per_core": per_core,
            "ram_percent": ram_percent,
            "ram_used_gb": ram_used_gb,
            "ram_total_gb": ram_total_gb,
            "disk_percent": disk_percent,
            "disk_used_gb": disk_used_gb,
            "disk_total_gb": disk_total_gb,
            "disk_mount": primary_path,
            "disk_partitions": partitions[:6],
            "net_sent_kbps": max(0.0, sent_kbps),
            "net_recv_kbps": max(0.0, recv_kbps),
            "uptime_sec": uptime_sec,
            "process_count": process_count,
            "timestamp": now_wall,
        }

