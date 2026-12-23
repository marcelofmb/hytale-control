"""Async subprocess supervisor and WebSocket log broadcaster for Hytale Control."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import shutil
import signal
import sys
import time
from collections import deque
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any

from app.config import AppConfig, SettingsStore, ensure_server_layout
from app.player_manager import PlayerManager
from app.security import SecurityValidationError, sanitize_console_input, strip_ansi, validate_start_command

logger = logging.getLogger(__name__)

_MAX_LOG_LINES = 1000
_MAX_LOG_FILE_BYTES = 5 * 1024 * 1024  # 5 MiB rotation
_SUBPROCESS_STREAM_LIMIT = 1024 * 1024  # 1 MiB per line
_MAX_SUBSCRIBERS = 32
_READY_MARKERS = (
    "server started!",
    "done (",
    "listening on udp",
    "hytale server booted",
)
_SAFE_SUBPROCESS_ENV_KEYS = ("PATH", "HOME", "LANG", "LC_ALL", "JAVA_HOME", "TERM", "TZ")


class ServerStatus(str, Enum):
    STOPPED = "Stopped"
    STARTING = "Starting"
    RUNNING = "Running"
    STOPPING = "Stopping"


class ServerConflictError(RuntimeError):
    """Raised when an operation conflicts with the current server state."""


class ServerManager:
    """Supervises the Hytale dedicated server (or mock server) as a child process."""

    def __init__(
        self,
        config: AppConfig,
        settings_store: SettingsStore,
        player_manager: PlayerManager | None = None,
    ) -> None:
        self._config = config
        self._settings_store = settings_store
        self._player_manager = player_manager
        self._status = ServerStatus.STOPPED
        self._process: asyncio.subprocess.Process | None = None
        self._started_at: float | None = None
        self._log_buffer: deque[dict[str, Any]] = deque(maxlen=_MAX_LOG_LINES)
        self._subscribers: set[asyncio.Queue[dict[str, Any]]] = set()
        self._state_lock = asyncio.Lock()
        self._stdin_lock = asyncio.Lock()
        self._restart_lock = asyncio.Lock()
        self._io_tasks: list[asyncio.Task[None]] = []
        self._ready_task: asyncio.Task[None] | None = None
        self._watch_task: asyncio.Task[None] | None = None
        self._logs_dir = config.server_data_dir / "logs"
        if not self._logs_dir.is_symlink():
            self._logs_dir.mkdir(parents=True, exist_ok=True)

    @property
    def status(self) -> ServerStatus:
        return self._status

    @property
    def pid(self) -> int | None:
        if self._process is not None and self._process.returncode is None:
            return self._process.pid
        return None

    @property
    def uptime_seconds(self) -> int:
        if self._started_at is None or self._status == ServerStatus.STOPPED:
            return 0
        return max(0, int(time.monotonic() - self._started_at))

    def get_state(self) -> dict[str, Any]:
        return {
            "status": self._status.value,
            "pid": self.pid,
            "uptime_seconds": self.uptime_seconds,
            "mock_mode": self._config.mock_server,
        }

    def get_log_history(self) -> list[dict[str, Any]]:
        return list(self._log_buffer)

    def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        if len(self._subscribers) >= _MAX_SUBSCRIBERS:
            raise ServerConflictError("Maximum concurrent console connections reached.")
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=256)
        self._subscribers.add(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue[dict[str, Any]]) -> None:
        self._subscribers.discard(queue)

    def _broadcast(self, event: dict[str, Any]) -> None:
        for queue in list(self._subscribers):
            if queue.full():
                try:
                    queue.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                pass

    def _append_log_file(self, filename: str, timestamp: str, line: str) -> None:
        try:
            if self._logs_dir.is_symlink():
                return
            self._logs_dir.mkdir(parents=True, exist_ok=True)
            log_path = self._logs_dir / filename
            if log_path.is_symlink():
                return
            if log_path.exists() and log_path.stat().st_size >= _MAX_LOG_FILE_BYTES:
                backup = self._logs_dir / f"{filename}.1"
                if not backup.is_symlink():
                    os.replace(log_path, backup)
            with log_path.open("a", encoding="utf-8") as handle:
                handle.write(f"{timestamp} {line}\n")
        except OSError:
            pass

    def _emit_log(self, line: str, stream: str = "stdout", *, log_category: str | None = None) -> None:
        clean_line = strip_ansi(line).rstrip("\r\n")
        if not clean_line:
            return
        timestamp = datetime.now(timezone.utc).isoformat()
        entry = {
            "type": "log",
            "timestamp": timestamp,
            "stream": stream,
            "line": clean_line,
        }
        self._log_buffer.append(entry)
        self._broadcast(entry)

        if log_category == "panel" or stream in ("system", "input"):
            target_file = "panel.log"
        else:
            target_file = "server.log"
        self._append_log_file(target_file, timestamp, clean_line)

        if (
            self._player_manager is not None
            and log_category != "panel"
            and stream in ("stdout", "stderr")
        ):
            if self._player_manager.process_log_line(clean_line):
                self._broadcast({"type": "players", "online": self._player_manager.get_online()})

    def _set_status(self, new_status: ServerStatus) -> None:
        self._status = new_status
        self._broadcast({"type": "status", **self.get_state()})

    def _build_subprocess_env(self) -> dict[str, str]:
        """Build a minimal allowlisted environment excluding panel secrets."""
        env = {k: os.environ[k] for k in _SAFE_SUBPROCESS_ENV_KEYS if k in os.environ}
        env["GAME_PORT"] = str(self._config.game_port)
        return env

    def seed_mock_data_if_needed(self) -> None:
        """Create harmless sample Crafty-style layout files in mock mode for testing."""
        ensure_server_layout(self._config.server_data_dir)
        if not self._config.mock_server:
            return

        data_dir = self._config.server_data_dir
        configs_dir = data_dir / "configs"
        worlds_dir = data_dir / "worlds"
        plugins_dir = data_dir / "plugins"
        logs_dir = data_dir / "logs"

        config_file = configs_dir / "config.json"
        if not config_file.exists():
            sample_config = {
                "Version": 3,
                "ServerName": "Hytale Control Mock Server",
                "MOTD": "Self-hosted with Hytale Control",
                "Password": "",
                "MaxPlayers": 20,
                "MaxViewRadius": 12,
                "Defaults": {
                    "World": "default",
                    "GameMode": "Adventure",
                },
            }
            config_file.write_text(json.dumps(sample_config, indent=2) + "\n", encoding="utf-8")

        props_file = configs_dir / "server.properties"
        if not props_file.exists():
            props_file.write_text(
                "# Hytale sample properties\n"
                f"server-port={self._config.game_port}\n"
                "motd=Self-hosted with Hytale Control\n"
                "max-players=20\n"
                "view-distance=12\n",
                encoding="utf-8",
            )

        yaml_file = configs_dir / "settings.yaml"
        if not yaml_file.exists():
            yaml_file.write_text(
                "server:\n"
                "  name: Hytale Control Mock Server\n"
                "  world: default\n"
                "  auto_save_minutes: 15\n",
                encoding="utf-8",
            )

        perms_file = configs_dir / "permissions.json"
        if not perms_file.exists():
            perms_file.write_text(
                json.dumps({"users": {}, "groups": {"OP": [], "Adventure": []}}, indent=2) + "\n",
                encoding="utf-8",
            )

        whitelist_file = configs_dir / "whitelist.json"
        if not whitelist_file.exists():
            whitelist_file.write_text(
                json.dumps({"enabled": False, "players": ["Alex"]}, indent=2) + "\n",
                encoding="utf-8",
            )

        bans_file = configs_dir / "bans.json"
        if not bans_file.exists():
            bans_file.write_text(json.dumps({"banned": []}, indent=2) + "\n", encoding="utf-8")

        default_world = worlds_dir / "default"
        if not default_world.exists():
            default_world.mkdir(parents=True, exist_ok=True)
            sample_world_config = {
                "Version": 4,
                "Seed": 123456789,
                "IsPvpEnabled": False,
                "IsFallDamageEnabled": True,
                "IsGameTimePaused": False,
                "IsSpawningNPC": True,
            }
            (default_world / "config.json").write_text(
                json.dumps(sample_world_config, indent=2) + "\n", encoding="utf-8"
            )
            (default_world / "world-meta.txt").write_text(
                "Mock world metadata created for backup testing.\n", encoding="utf-8"
            )

        if not any(plugins_dir.iterdir()):
            (plugins_dir / "hytale-essentials-1.0.0.jar").write_bytes(b"MOCK-PLUGIN-ARCHIVE")
            (plugins_dir / "world-guard-0.9.jar.disabled").write_bytes(b"MOCK-PLUGIN-ARCHIVE")

        panel_log = logs_dir / "panel.log"
        if not panel_log.exists():
            panel_log.write_text(
                f"{datetime.now(timezone.utc).isoformat()} [PANEL] Mock workspace initialized.\n",
                encoding="utf-8",
            )

        logger.info("Seeded mock Crafty-style Hytale workspace inside server data directory.")

    def _build_launch_argv(self) -> list[str]:
        if self._config.mock_server:
            mock_script = Path(__file__).resolve().parent / "mock_server.py"
            return [sys.executable, "-u", str(mock_script)]

        effective = self._settings_store.get_effective()
        argv = validate_start_command(
            effective["start_command"],
            self._config.server_data_dir,
            set(self._config.allowed_executables),
        )
        executable = argv[0]
        if "/" in executable:
            exec_path = Path(executable)
            if not exec_path.is_file():
                raise FileNotFoundError(f"Launch script not found: {exec_path.name}")
            if not os.access(exec_path, os.X_OK):
                raise SecurityValidationError(f"Launch script is not executable: {exec_path.name}")
        elif shutil.which(executable) is None:
            raise FileNotFoundError(f"Executable '{executable}' was not found in PATH.")

        return argv

    async def _read_stream(
        self,
        stream: asyncio.StreamReader | None,
        stream_name: str,
    ) -> None:
        if stream is None:
            return
        while True:
            try:
                raw = await stream.readline()
            except ValueError:
                # Overlong line exceeded stream limit; drain safely and continue reading.
                raw = await stream.read(65536)
                if raw:
                    self._emit_log(
                        raw.decode("utf-8", errors="replace") + " [truncated]",
                        stream=stream_name,
                    )
                continue
            if not raw:
                break
            text = raw.decode("utf-8", errors="replace")
            self._emit_log(text, stream=stream_name)
            if self._status == ServerStatus.STARTING:
                lower = text.lower()
                if any(marker in lower for marker in _READY_MARKERS):
                    self._set_status(ServerStatus.RUNNING)

    async def _mark_running_fallback(self, proc: asyncio.subprocess.Process) -> None:
        await asyncio.sleep(1.5)
        if self._process is proc and proc.returncode is None and self._status == ServerStatus.STARTING:
            self._set_status(ServerStatus.RUNNING)

    async def _watch_process_exit(self, proc: asyncio.subprocess.Process) -> None:
        returncode = await proc.wait()
        if self._io_tasks:
            try:
                await asyncio.wait_for(
                    asyncio.gather(*self._io_tasks, return_exceptions=True),
                    timeout=3.0,
                )
            except asyncio.TimeoutError:
                for task in self._io_tasks:
                    task.cancel()
            self._io_tasks.clear()
        if self._ready_task is not None and not self._ready_task.done():
            self._ready_task.cancel()
            try:
                await self._ready_task
            except asyncio.CancelledError:
                pass
        self._ready_task = None

        if self._process is proc:
            self._process = None
            self._started_at = None
            if self._player_manager is not None:
                self._player_manager.clear_online()
                self._broadcast({"type": "players", "online": []})
            self._set_status(ServerStatus.STOPPED)
            self._emit_log(f"[PANEL] Server process exited with code {returncode}.", stream="system")

    async def _await_exit_watcher(self) -> None:
        watch = self._watch_task
        if watch is not None and not watch.done():
            try:
                await asyncio.wait_for(asyncio.shield(watch), timeout=4.0)
            except asyncio.TimeoutError:
                pass

    async def start(self) -> dict[str, Any]:
        """Start the dedicated server subprocess."""
        async with self._state_lock:
            if self._status != ServerStatus.STOPPED or (
                self._process is not None and self._process.returncode is None
            ):
                raise ServerConflictError(f"Server is already {self._status.value}.")

            argv = self._build_launch_argv()
            if self._player_manager is not None:
                self._player_manager.clear_online()
                self._broadcast({"type": "players", "online": []})
            self._set_status(ServerStatus.STARTING)
            mode_label = "mock server" if self._config.mock_server else "Hytale dedicated server"
            self._emit_log(f"[PANEL] Starting {mode_label}...", stream="system")

            try:
                proc = await asyncio.create_subprocess_exec(
                    *argv,
                    cwd=str(self._config.server_data_dir),
                    env=self._build_subprocess_env(),
                    limit=_SUBPROCESS_STREAM_LIMIT,
                    stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    start_new_session=True,
                )
            except Exception as exc:
                self._set_status(ServerStatus.STOPPED)
                self._emit_log(
                    f"[PANEL] Failed to start server: {exc}",
                    stream="stderr",
                    log_category="panel",
                )
                raise

            self._process = proc
            self._started_at = time.monotonic()
            self._io_tasks = [
                asyncio.create_task(self._read_stream(proc.stdout, "stdout")),
                asyncio.create_task(self._read_stream(proc.stderr, "stderr")),
            ]
            self._ready_task = asyncio.create_task(self._mark_running_fallback(proc))
            self._watch_task = asyncio.create_task(self._watch_process_exit(proc))
            return self.get_state()

    def _signal_process_group(self, proc: asyncio.subprocess.Process, sig: signal.Signals) -> None:
        if proc.returncode is not None:
            return
        try:
            pgid = os.getpgid(proc.pid)
            os.killpg(pgid, sig)
        except ProcessLookupError:
            pass
        except OSError:
            try:
                proc.send_signal(sig)
            except ProcessLookupError:
                pass

    async def _write_stdin(self, proc: asyncio.subprocess.Process, command: str) -> None:
        async with self._stdin_lock:
            if proc.stdin is None or proc.stdin.is_closing():
                raise ServerConflictError("Server stdin is not available.")
            proc.stdin.write((command + "\n").encode("utf-8"))
            await proc.stdin.drain()

    async def stop(self) -> dict[str, Any]:
        """Gracefully stop the server without blocking force_kill()."""
        async with self._state_lock:
            proc = self._process
            if proc is None or proc.returncode is not None or self._status == ServerStatus.STOPPED:
                self._status = ServerStatus.STOPPED
                self._process = None
                self._started_at = None
                if self._player_manager is not None:
                    self._player_manager.clear_online()
                    self._broadcast({"type": "players", "online": []})
                self._set_status(ServerStatus.STOPPED)
                return self.get_state()

            effective = self._settings_store.get_effective()
            stop_cmd = "stop" if self._config.mock_server else effective["stop_command"]
            timeout = int(effective["graceful_stop_timeout"])
            self._set_status(ServerStatus.STOPPING)

        # Wait outside _state_lock so Force Kill can immediately escalate if hung.
        self._emit_log(f"[PANEL] Sending graceful shutdown command: {stop_cmd}", stream="system")
        try:
            await self._write_stdin(proc, stop_cmd)
        except (OSError, ServerConflictError):
            self._emit_log("[PANEL] Could not write to stdin; sending SIGTERM.", stream="system")
            self._signal_process_group(proc, signal.SIGTERM)

        try:
            await asyncio.wait_for(proc.wait(), timeout=timeout)
        except asyncio.TimeoutError:
            self._emit_log(
                f"[PANEL] Graceful shutdown timed out after {timeout}s; sending SIGTERM...",
                stream="system",
            )
            self._signal_process_group(proc, signal.SIGTERM)
            try:
                await asyncio.wait_for(proc.wait(), timeout=5.0)
            except asyncio.TimeoutError:
                self._emit_log(
                    "[PANEL] Server did not exit after SIGTERM; escalating to SIGKILL.",
                    stream="stderr",
                    log_category="panel",
                )
                self._signal_process_group(proc, signal.SIGKILL)
                await proc.wait()

        await self._await_exit_watcher()
        return self.get_state()

    async def force_kill(self) -> dict[str, Any]:
        """Immediately terminate the server process group with SIGKILL."""
        proc = self._process
        if proc is None or proc.returncode is not None:
            async with self._state_lock:
                self._process = None
                self._started_at = None
                if self._player_manager is not None:
                    self._player_manager.clear_online()
                    self._broadcast({"type": "players", "online": []})
                self._set_status(ServerStatus.STOPPED)
                return self.get_state()

        self._set_status(ServerStatus.STOPPING)
        self._emit_log(
            "[PANEL] Force-killing server process (SIGKILL)...",
            stream="stderr",
            log_category="panel",
        )
        self._signal_process_group(proc, signal.SIGKILL)
        await proc.wait()
        await self._await_exit_watcher()
        return self.get_state()

    async def restart(self) -> dict[str, Any]:
        """Serialize stop+start so concurrent lifecycle calls cannot interleave."""
        async with self._restart_lock:
            if self._status != ServerStatus.STOPPED or self._process is not None:
                await self.stop()
            return await self.start()

    async def send_command(self, raw_command: str) -> str:
        """Sanitize and write a console command directly to the running server's stdin."""
        cleaned = sanitize_console_input(raw_command)
        proc = self._process
        if (
            proc is None
            or proc.returncode is not None
            or self._status not in (ServerStatus.STARTING, ServerStatus.RUNNING)
        ):
            raise ServerConflictError("Server is not running.")

        try:
            await self._write_stdin(proc, cleaned)
        except OSError as exc:
            raise ServerConflictError("Server stdin stream closed.") from exc
        self._emit_log(f"> {cleaned}", stream="input")
        return cleaned

    async def shutdown(self) -> None:
        """Gracefully shut down any active child server on container stop."""
        if self._status != ServerStatus.STOPPED and self._process is not None:
            try:
                await self.stop()
            except Exception as exc:
                logger.warning("Error during shutdown stop: %s", exc)
