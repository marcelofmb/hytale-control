"""Mock Hytale Dedicated Server for UI, console streaming, players, and backup testing."""

from __future__ import annotations

import os
import select
import signal
import sys
import threading
import time
from datetime import datetime, timezone

_stop_event = threading.Event()
_start_time = time.monotonic()
_online_players: list[str] = ["Alex", "Kweebec"]

_HEARTBEAT_MESSAGES = (
    "[INFO] [Tick] 20.0 TPS | Players: {count}/20 | Chunks loaded: 144",
    "[INFO] [World] Auto-saving world 'default'...",
    "[INFO] [Network] QUIC listener active on UDP {port} (mock)",
    "[INFO] [Tick] 19.9 TPS | Entity count: 87 | Heap usage: 18% (mock)",
)


def _log(message: str, *, stream=None) -> None:
    target = stream if stream is not None else sys.stdout
    timestamp = datetime.now(timezone.utc).strftime("%H:%M:%S")
    target.write(f"[{timestamp}] {message}\n")
    target.flush()


def _handle_signal(signum: int, _frame) -> None:
    _log(f"[INFO] [Server] Received signal {signum}, shutting down mock server...")
    _stop_event.set()


def _heartbeat_worker(port: int) -> None:
    idx = 0
    while not _stop_event.wait(4.0):
        template = _HEARTBEAT_MESSAGES[idx % len(_HEARTBEAT_MESSAGES)]
        _log(template.format(count=len(_online_players), port=port))
        idx += 1


def _handle_command(raw_line: str) -> None:
    cleaned = raw_line.strip()
    if not cleaned:
        return

    normalized = cleaned[1:] if cleaned.startswith("/") else cleaned
    parts = normalized.split()
    cmd = parts[0].lower()
    args = parts[1:]

    if cmd == "help":
        _log("[INFO] [Commands] Available mock commands:")
        _log("[INFO] [Commands]   help                           - Show this help message")
        _log("[INFO] [Commands]   status                         - Display mock server status")
        _log("[INFO] [Commands]   players / who                  - List online mock players")
        _log("[INFO] [Commands]   save                           - Trigger a mock world save")
        _log("[INFO] [Commands]   say <message>                  - Broadcast a server message")
        _log("[INFO] [Commands]   kick <player> [reason]         - Kick a player")
        _log("[INFO] [Commands]   ban <player> [--reason text]   - Ban a player")
        _log("[INFO] [Commands]   unban <player>                 - Unban a player")
        _log("[INFO] [Commands]   op add|remove <player>         - Manage operators")
        _log("[INFO] [Commands]   whitelist add|remove|enable|disable")
        _log("[INFO] [Commands]   mockjoin <player>              - Simulate a player joining")
        _log("[INFO] [Commands]   stop                           - Gracefully stop the mock server")
    elif cmd == "status":
        uptime = int(time.monotonic() - _start_time)
        _log(
            f"[INFO] [Status] State: Running (MOCK) | Uptime: {uptime}s | "
            f"TPS: 20.0 | Players: {len(_online_players)}/20 | World: default"
        )
    elif cmd in ("players", "who"):
        names = ", ".join(_online_players) if _online_players else "(none)"
        _log(f"[INFO] [Players] Online players ({len(_online_players)}/20): {names}")
    elif cmd == "save":
        _log("[INFO] [World] Saving world 'default'...")
        _log("[INFO] [World] World saved successfully (mock).")
    elif cmd == "say":
        message = " ".join(args) if args else "(empty message)"
        _log(f"[INFO] [Broadcast] [SERVER] {message}")
    elif cmd == "mockjoin" and args:
        player = args[0]
        if player not in _online_players:
            _online_players.append(player)
        _log(f"[INFO] [Server] Player '{player}' joined the server")
    elif cmd == "kick" and args:
        player = args[0]
        reason = " ".join(args[1:]) if len(args) > 1 else "Kicked by admin"
        _online_players[:] = [p for p in _online_players if p.lower() != player.lower()]
        _log(f"[INFO] [Moderation] Kicked player '{player}' ({reason})")
    elif cmd == "ban" and args:
        player = args[0]
        _online_players[:] = [p for p in _online_players if p.lower() != player.lower()]
        _log(f"[INFO] [Moderation] Banned player '{player}'")
    elif cmd == "unban" and args:
        _log(f"[INFO] [Moderation] Unbanned player '{args[0]}'")
    elif cmd == "op" and len(args) >= 2:
        sub, player = args[0].lower(), args[1]
        if sub == "add":
            _log(f"[INFO] [Permissions] Granted OP to '{player}'")
        elif sub == "remove":
            _log(f"[INFO] [Permissions] Removed OP from '{player}'")
        else:
            _log("[WARN] [Permissions] Usage: /op add|remove <player>")
    elif cmd == "whitelist" and args:
        sub = args[0].lower()
        if sub in ("enable", "disable"):
            _log(f"[INFO] [Whitelist] Whitelist {sub}d.")
        elif sub in ("add", "remove") and len(args) >= 2:
            _log(f"[INFO] [Whitelist] Whitelist {sub}: '{args[1]}'")
        else:
            _log("[WARN] [Whitelist] Usage: /whitelist add|remove <player> | enable | disable")
    elif cmd in ("stop", "shutdown"):
        _log("[INFO] [Server] Stopping Hytale Dedicated Server (MOCK MODE)...")
        _log("[INFO] [World] Flushing world 'default' to disk...")
        _stop_event.set()
    else:
        _log(f"[WARN] [Commands] Unknown command '{cmd}'. Type 'help' for a list of commands.")


def main() -> int:
    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    try:
        port = int(os.environ.get("GAME_PORT", "5520"))
    except ValueError:
        port = 5520

    _log("[INFO] [Bootstrap] Starting Hytale Dedicated Server (MOCK MODE)...")
    _log("[INFO] [Bootstrap] Loading Assets.zip (mock placeholder)...")
    time.sleep(0.15)
    _log("[INFO] [World] Loading world 'default' from worlds/default...")
    time.sleep(0.15)
    _log(f"[INFO] [Network] Listening on UDP 0.0.0.0:{port} (QUIC/mock)")
    _log("[INFO] [Bootstrap] Server started! Type 'help' for commands.")
    for player in _online_players:
        _log(f"[INFO] [Server] Player '{player}' joined the server")

    heartbeat = threading.Thread(target=_heartbeat_worker, args=(port,), daemon=True)
    heartbeat.start()

    try:
        while not _stop_event.is_set():
            try:
                ready, _, _ = select.select([sys.stdin], [], [], 0.25)
            except (OSError, ValueError):
                time.sleep(0.1)
                continue
            if not ready:
                continue
            line = sys.stdin.readline()
            if not line:
                time.sleep(0.1)
                continue
            _handle_command(line)
    except KeyboardInterrupt:
        _log("[INFO] [Server] Interrupted, shutting down...")
        _stop_event.set()

    _stop_event.set()
    heartbeat.join(timeout=1.0)
    time.sleep(0.15)
    _log("[INFO] [Server] Mock server stopped cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
