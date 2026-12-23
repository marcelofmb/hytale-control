"""Player tracking (live log parsing) and whitelist/operator/ban list management."""

from __future__ import annotations

import json
import logging
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.security import SecurityValidationError, validate_player_name, validate_reason

logger = logging.getLogger(__name__)

_MAX_LIST_FILE_BYTES = 1 * 1024 * 1024
_MAX_ONLINE_PLAYERS = 500

# Anchored server-event patterns to reduce false positives from chat or startup text.
_JOIN_PATTERNS = (
    re.compile(r"Player\s+'([A-Za-z0-9_][A-Za-z0-9_.-]{1,35})'\s+joined\b", re.IGNORECASE),
    re.compile(r"Player\s+([A-Za-z0-9_][A-Za-z0-9_.-]{1,35})\s+joined\s+the\s+(?:game|server)\b", re.IGNORECASE),
    re.compile(r"\]\s+([A-Za-z0-9_][A-Za-z0-9_.-]{1,35})\s+joined\s+the\s+(?:game|server)\b", re.IGNORECASE),
)

_LEAVE_PATTERNS = (
    re.compile(r"Player\s+'([A-Za-z0-9_][A-Za-z0-9_.-]{1,35})'\s+left\b", re.IGNORECASE),
    re.compile(r"Player\s+([A-Za-z0-9_][A-Za-z0-9_.-]{1,35})\s+left\s+the\s+(?:game|server)\b", re.IGNORECASE),
    re.compile(r"\]\s+([A-Za-z0-9_][A-Za-z0-9_.-]{1,35})\s+left\s+the\s+(?:game|server)\b", re.IGNORECASE),
    re.compile(r"Kicked\s+player\s+'?([A-Za-z0-9_][A-Za-z0-9_.-]{1,35})'?", re.IGNORECASE),
    re.compile(r"Banned\s+player\s+'?([A-Za-z0-9_][A-Za-z0-9_.-]{1,35})'?", re.IGNORECASE),
)

VALID_ACTIONS = frozenset(
    {
        "kick",
        "ban",
        "unban",
        "op",
        "deop",
        "whitelist_add",
        "whitelist_remove",
        "whitelist_enable",
        "whitelist_disable",
    }
)


class PlayerManager:
    """Tracks live online players from stdout/stderr and persists list JSON files."""

    def __init__(self, server_data_dir: Path) -> None:
        self._base_dir = Path(os.path.realpath(server_data_dir))
        self._configs_dir = self._base_dir / "configs"
        if self._configs_dir.is_symlink():
            raise SecurityValidationError("configs directory must not be a symlink.")
        self._configs_dir.mkdir(parents=True, exist_ok=True)
        self._online: dict[str, dict[str, str]] = {}

    def _resolve_list_file(self, filename: str) -> Path:
        root_candidate = self._base_dir / filename
        if root_candidate.exists() and not root_candidate.is_symlink():
            return root_candidate
        if self._configs_dir.is_symlink():
            raise SecurityValidationError("configs directory must not be a symlink.")
        return self._configs_dir / filename

    def _read_json(self, path: Path, default: Any, *, strict: bool = False) -> Any:
        if not path.exists():
            return default
        if path.is_symlink():
            if strict:
                raise SecurityValidationError(f"Refusing to read symlink: {path.name}")
            return default
        try:
            if path.stat().st_size > _MAX_LIST_FILE_BYTES:
                raise ValueError(f"{path.name} exceeds maximum supported size of 1 MiB.")
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            if strict:
                raise ValueError(f"Could not parse {path.name}; fix the file before modifying it.") from exc
            logger.warning("Could not parse %s; using default structure for read.", path.name)
            return default
        return data

    def _write_json_atomic(self, path: Path, payload: Any) -> None:
        if path.parent.is_symlink() or path.is_symlink():
            raise SecurityValidationError(f"Refusing to overwrite symlink: {path.name}")
        path.parent.mkdir(parents=True, exist_ok=True)
        raw = json.dumps(payload, indent=2) + "\n"
        fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=".plist-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(raw)
            os.chmod(tmp_name, 0o644)
            os.replace(tmp_name, path)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def clear_online(self) -> None:
        """Clear tracked online players (e.g., when server stops)."""
        self._online.clear()

    def get_online(self) -> list[dict[str, str]]:
        return sorted(self._online.values(), key=lambda item: item["name"].lower())

    def process_log_line(self, line: str) -> bool:
        """Inspect a server log line for player join/leave events."""
        for pattern in _JOIN_PATTERNS:
            match = pattern.search(line)
            if match:
                raw_name = match.group(1)
                if ".." in raw_name:
                    return False
                key = raw_name.lower()
                if key not in self._online and len(self._online) < _MAX_ONLINE_PLAYERS:
                    self._online[key] = {
                        "name": raw_name,
                        "joined_at": datetime.now(timezone.utc).isoformat(),
                    }
                    return True
                return False

        for pattern in _LEAVE_PATTERNS:
            match = pattern.search(line)
            if match:
                key = match.group(1).lower()
                if key in self._online:
                    self._online.pop(key, None)
                    return True
                return False

        return False

    def _load_whitelist(self, *, strict: bool = False) -> tuple[Path, dict[str, Any]]:
        path = self._resolve_list_file("whitelist.json")
        data = self._read_json(path, {"enabled": False, "players": []}, strict=strict)
        if not isinstance(data, dict):
            if strict:
                raise ValueError("whitelist.json must contain a JSON object.")
            data = {"enabled": False, "players": []}
        enabled = bool(data.get("enabled", False))
        raw_players = data.get("players", data.get("list", []))
        if not isinstance(raw_players, list):
            raw_players = []
        seen: dict[str, str] = {}
        for p in raw_players:
            s = str(p).strip()
            if s and s.lower() not in seen:
                seen[s.lower()] = s
        players = sorted(seen.values(), key=str.lower)
        return path, {"enabled": enabled, "players": players}

    def _load_permissions(self, *, strict: bool = False) -> tuple[Path, dict[str, Any]]:
        path = self._resolve_list_file("permissions.json")
        data = self._read_json(path, {"users": {}, "groups": {"OP": [], "Adventure": []}}, strict=strict)
        if not isinstance(data, dict):
            if strict:
                raise ValueError("permissions.json must contain a JSON object.")
            data = {"users": {}, "groups": {"OP": [], "Adventure": []}}
        groups = data.get("groups")
        if not isinstance(groups, dict):
            groups = {}
            data["groups"] = groups
        if "OP" not in groups or not isinstance(groups["OP"], list):
            groups["OP"] = []
        if "users" not in data or not isinstance(data["users"], dict):
            data["users"] = {}
        return path, data

    def _load_bans(self, *, strict: bool = False) -> tuple[Path, list[dict[str, str]]]:
        path = self._resolve_list_file("bans.json")
        data = self._read_json(path, {"banned": []}, strict=strict)
        raw_list: Any = []
        if isinstance(data, dict):
            raw_list = data.get("banned", data.get("bans", []))
        elif isinstance(data, list):
            raw_list = data
        elif strict:
            raise ValueError("bans.json must contain a JSON object or list.")
        if not isinstance(raw_list, list):
            raw_list = []

        normalized: list[dict[str, str]] = []
        seen: set[str] = set()
        for entry in raw_list:
            if isinstance(entry, str):
                name = entry.strip()
                reason = ""
                banned_at = ""
            elif isinstance(entry, dict):
                name = str(entry.get("name", "")).strip()
                reason = str(entry.get("reason", "")).strip()
                banned_at = str(entry.get("banned_at", "")).strip()
            else:
                continue
            if name and name.lower() not in seen:
                seen.add(name.lower())
                normalized.append({"name": name, "reason": reason, "banned_at": banned_at})
        normalized.sort(key=lambda item: item["name"].lower())
        return path, normalized

    def get_snapshot(self) -> dict[str, Any]:
        """Return online players, whitelist, operators, and banned players."""
        _, whitelist = self._load_whitelist(strict=False)
        _, perms = self._load_permissions(strict=False)
        seen_ops: dict[str, str] = {}
        for name in perms["groups"].get("OP", []):
            s = str(name).strip()
            if s and s.lower() not in seen_ops:
                seen_ops[s.lower()] = s
        ops = sorted(seen_ops.values(), key=str.lower)
        _, banned = self._load_bans(strict=False)
        return {
            "online": self.get_online(),
            "whitelist": whitelist,
            "operators": ops,
            "banned": banned,
        }

    async def apply_action(
        self,
        *,
        action: str,
        player: str | None,
        reason: str | None,
        server_manager: Any,
    ) -> dict[str, Any]:
        """Apply a player management action to running server stdin and JSON lists."""
        if action not in VALID_ACTIONS:
            raise SecurityValidationError(f"Unsupported player action: '{action}'.")

        safe_reason = validate_reason(reason)
        needs_player = action not in ("whitelist_enable", "whitelist_disable")
        safe_player = validate_player_name(player or "") if needs_player else ""

        running = server_manager.pid is not None and server_manager.status.value in (
            "Starting",
            "Running",
        )
        console_cmd: str | None = None

        if action == "kick":
            if not running:
                from app.server_manager import ServerConflictError

                raise ServerConflictError("Server must be running to kick a player.")
            console_cmd = f"/kick {safe_player}" + (f" {safe_reason}" if safe_reason else "")
            await server_manager.send_command(console_cmd)

        elif action == "ban":
            bans_path, bans = self._load_bans(strict=True)
            if running:
                reason_arg = f' --reason "{safe_reason}"' if safe_reason else ""
                console_cmd = f"/ban {safe_player}{reason_arg}"
                await server_manager.send_command(console_cmd)
            if all(item["name"].lower() != safe_player.lower() for item in bans):
                bans.append(
                    {
                        "name": safe_player,
                        "reason": safe_reason,
                        "banned_at": datetime.now(timezone.utc).isoformat(),
                    }
                )
                bans.sort(key=lambda item: item["name"].lower())
                self._write_json_atomic(bans_path, {"banned": bans})

        elif action == "unban":
            bans_path, bans = self._load_bans(strict=True)
            if running:
                console_cmd = f"/unban {safe_player}"
                await server_manager.send_command(console_cmd)
            updated = [item for item in bans if item["name"].lower() != safe_player.lower()]
            self._write_json_atomic(bans_path, {"banned": updated})

        elif action == "op":
            perms_path, perms = self._load_permissions(strict=True)
            if running:
                console_cmd = f"/op add {safe_player}"
                await server_manager.send_command(console_cmd)
            seen_ops = {
                str(p).strip().lower(): str(p).strip()
                for p in perms["groups"].get("OP", [])
                if str(p).strip()
            }
            seen_ops.setdefault(safe_player.lower(), safe_player)
            perms["groups"]["OP"] = sorted(seen_ops.values(), key=str.lower)
            self._write_json_atomic(perms_path, perms)

        elif action == "deop":
            perms_path, perms = self._load_permissions(strict=True)
            if running:
                console_cmd = f"/op remove {safe_player}"
                await server_manager.send_command(console_cmd)
            op_list = [
                str(p).strip()
                for p in perms["groups"].get("OP", [])
                if str(p).strip() and str(p).strip().lower() != safe_player.lower()
            ]
            perms["groups"]["OP"] = op_list
            self._write_json_atomic(perms_path, perms)

        elif action == "whitelist_add":
            wl_path, wl = self._load_whitelist(strict=True)
            if running:
                console_cmd = f"/whitelist add {safe_player}"
                await server_manager.send_command(console_cmd)
            if all(p.lower() != safe_player.lower() for p in wl["players"]):
                wl["players"].append(safe_player)
                wl["players"].sort(key=str.lower)
                self._write_json_atomic(wl_path, wl)

        elif action == "whitelist_remove":
            wl_path, wl = self._load_whitelist(strict=True)
            if running:
                console_cmd = f"/whitelist remove {safe_player}"
                await server_manager.send_command(console_cmd)
            wl["players"] = [p for p in wl["players"] if p.lower() != safe_player.lower()]
            self._write_json_atomic(wl_path, wl)

        elif action == "whitelist_enable":
            wl_path, wl = self._load_whitelist(strict=True)
            if running:
                console_cmd = "/whitelist enable"
                await server_manager.send_command(console_cmd)
            wl["enabled"] = True
            self._write_json_atomic(wl_path, wl)

        elif action == "whitelist_disable":
            wl_path, wl = self._load_whitelist(strict=True)
            if running:
                console_cmd = "/whitelist disable"
                await server_manager.send_command(console_cmd)
            wl["enabled"] = False
            self._write_json_atomic(wl_path, wl)

        return {
            "ok": True,
            "action": action,
            "command_sent": console_cmd,
            "players": self.get_snapshot(),
        }
