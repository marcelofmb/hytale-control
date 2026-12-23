"""Container-aware CPU, RAM, disk, and process uptime metrics collector."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import psutil

from app.server_manager import ServerManager

_HUGE_CGROUP_LIMIT = 1 << 60


def _read_int_file(path: Path) -> int | None:
    try:
        raw = path.read_text(encoding="utf-8").strip()
        if not raw or raw == "max":
            return None
        return int(raw)
    except (OSError, ValueError):
        return None


def _get_cgroup_memory_limit() -> int:
    v2_limit = _read_int_file(Path("/sys/fs/cgroup/memory.max"))
    if v2_limit is not None and 0 < v2_limit < _HUGE_CGROUP_LIMIT:
        return v2_limit

    v1_limit = _read_int_file(Path("/sys/fs/cgroup/memory/memory.limit_in_bytes"))
    if v1_limit is not None and 0 < v1_limit < _HUGE_CGROUP_LIMIT:
        return v1_limit

    return int(psutil.virtual_memory().total)


def _get_cgroup_memory_usage() -> int:
    v2_current = _read_int_file(Path("/sys/fs/cgroup/memory.current"))
    if v2_current is not None:
        stat_path = Path("/sys/fs/cgroup/memory.stat")
        inactive_file = 0
        try:
            for line in stat_path.read_text(encoding="utf-8").splitlines():
                parts = line.split()
                if len(parts) == 2 and parts[0] == "inactive_file":
                    inactive_file = int(parts[1])
                    break
        except (OSError, ValueError):
            inactive_file = 0
        return max(0, v2_current - inactive_file)

    v1_usage = _read_int_file(Path("/sys/fs/cgroup/memory/memory.usage_in_bytes"))
    if v1_usage is not None:
        return max(0, v1_usage)

    return int(psutil.virtual_memory().used)


class MetricsCollector:
    """Collects host/container resource metrics and child server process usage."""

    def __init__(self, server_data_dir: Path) -> None:
        self._server_data_dir = server_data_dir
        self._proc_cache: dict[tuple[int, float], psutil.Process] = {}
        psutil.cpu_percent(interval=None)

    def _get_process_tree_stats(self, pid: int | None) -> tuple[float, float]:
        if pid is None:
            self._proc_cache.clear()
            return 0.0, 0.0

        try:
            root = psutil.Process(pid)
            active_procs = [root, *root.children(recursive=True)]
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            self._proc_cache.clear()
            return 0.0, 0.0

        live_keys: set[tuple[int, float]] = set()
        total_cpu = 0.0
        total_rss = 0

        for proc in active_procs:
            try:
                key = (proc.pid, proc.create_time())
                live_keys.add(key)
                cached = self._proc_cache.get(key)
                if cached is None:
                    cached = proc
                    self._proc_cache[key] = cached
                    # Prime newly seen process object.
                    cached.cpu_percent(interval=None)
                else:
                    total_cpu += cached.cpu_percent(interval=None)
                total_rss += cached.memory_info().rss
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        for stale_key in [k for k in self._proc_cache if k not in live_keys]:
            self._proc_cache.pop(stale_key, None)

        return round(total_cpu, 1), round(total_rss / (1024 * 1024), 1)

    def collect(self, server_manager: ServerManager) -> dict[str, Any]:
        cpu_percent = round(float(psutil.cpu_percent(interval=None)), 1)
        mem_limit_bytes = max(1, _get_cgroup_memory_limit())
        mem_used_bytes = min(mem_limit_bytes, max(0, _get_cgroup_memory_usage()))
        mem_percent = round((mem_used_bytes / mem_limit_bytes) * 100.0, 1)

        server_cpu, server_mem_mb = self._get_process_tree_stats(server_manager.pid)

        try:
            disk = psutil.disk_usage(str(self._server_data_dir))
            disk_used_gb = round(disk.used / (1024**3), 2)
            disk_total_gb = round(disk.total / (1024**3), 2)
        except OSError:
            disk_used_gb = 0.0
            disk_total_gb = 0.0

        return {
            "cpu_percent": cpu_percent,
            "server_cpu_percent": server_cpu,
            "memory_used_mb": round(mem_used_bytes / (1024 * 1024), 1),
            "memory_limit_mb": round(mem_limit_bytes / (1024 * 1024), 1),
            "memory_percent": mem_percent,
            "server_memory_mb": server_mem_mb,
            "uptime_seconds": server_manager.uptime_seconds,
            "disk_used_gb": disk_used_gb,
            "disk_total_gb": disk_total_gb,
            "status": server_manager.status.value,
        }
