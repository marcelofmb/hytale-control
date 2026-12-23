"""Application configuration and persistent UI-editable settings."""

from __future__ import annotations

import json
import logging
import os
import secrets
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from argon2 import PasswordHasher

from app.security import (
    INTERNAL_DIR_NAME,
    SecurityValidationError,
    memory_spec_to_mb,
    resolve_confined_path,
    sanitize_console_input,
    validate_memory_spec,
    validate_start_command,
)

logger = logging.getLogger(__name__)

STRUCTURAL_DIRS = ("worlds", "plugins", "configs", "backups", "logs")
FORBIDDEN_WORLD_TOP_DIRS = frozenset({"backups", "logs", "plugins", "configs", INTERNAL_DIR_NAME})
DEFAULT_MEMORY_MIN = "4G"
DEFAULT_MEMORY_MAX = "4G"
DEFAULT_GAME_PORT = 5520
DEFAULT_STOP_COMMAND = "/stop"
DEFAULT_WORLD_DIR = "worlds"
DEFAULT_GRACEFUL_STOP_TIMEOUT = 30
DEFAULT_ALLOWED_EXECUTABLES = "java"
DEFAULT_SESSION_TTL_SECONDS = 43200
DEFAULT_TAILSCALE_SOCKET = "/var/run/tailscale/tailscaled.sock"
DEFAULT_TS_HOSTNAME = "hytale-server"

PLACEHOLDER_PASSWORDS = frozenset(
    {
        "",
        "change-me",
        "change-me-in-env",
        "changeme",
        "password",
        "admin",
        "12345678",
    }
)


def build_default_start_command(
    memory_min: str = DEFAULT_MEMORY_MIN,
    memory_max: str = DEFAULT_MEMORY_MAX,
    game_port: int = DEFAULT_GAME_PORT,
) -> str:
    """Build the pre-filled Java 25 G1GC launch command for Hytale Dedicated Server."""
    return (
        f"java -Xms{memory_min} -Xmx{memory_max} "
        "-XX:+UseG1GC -XX:+ParallelRefProcEnabled -XX:MaxGCPauseMillis=200 "
        "-XX:+DisableExplicitGC -XX:+UseCompactObjectHeaders "
        "-jar HytaleServer.jar --assets Assets.zip "
        f"--universe worlds --mods plugins --bind 0.0.0.0:{game_port}"
    )


DEFAULT_START_COMMAND = build_default_start_command()


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def _parse_int(value: str | None, default: int, minimum: int, maximum: int) -> int:
    if value is None or value.strip() == "":
        return default
    try:
        parsed = int(value.strip())
    except ValueError as exc:
        raise RuntimeError(f"Invalid integer configuration value: {value!r}") from exc
    return max(minimum, min(maximum, parsed))


@dataclass(frozen=True)
class AppConfig:
    """Immutable runtime configuration loaded from environment variables."""

    server_data_dir: Path
    admin_password_hash: str
    secret_key: str
    ephemeral_secret_key: bool
    mock_server: bool
    default_start_command: str
    default_stop_command: str
    default_world_dir: str
    default_graceful_stop_timeout: int
    allowed_executables: frozenset[str]
    auto_start_server: bool
    cookie_secure: bool
    session_ttl_seconds: int
    trust_proxy: bool
    memory_min: str = DEFAULT_MEMORY_MIN
    memory_max: str = DEFAULT_MEMORY_MAX
    game_port: int = DEFAULT_GAME_PORT
    tailscale_socket: str = DEFAULT_TAILSCALE_SOCKET
    ts_hostname: str = DEFAULT_TS_HOSTNAME


def hash_admin_password(plain_password: str) -> str:
    """Validate strength and hash an admin password using Argon2id."""
    if plain_password.strip().lower() in PLACEHOLDER_PASSWORDS:
        raise RuntimeError(
            "ADMIN_PASSWORD is missing or uses a default placeholder. "
            "Set a strong ADMIN_PASSWORD (at least 8 characters) in .env or CasaOS environment settings."
        )
    if len(plain_password.strip()) < 8:
        raise RuntimeError(
            "ADMIN_PASSWORD must be at least 8 characters long. "
            "Update ADMIN_PASSWORD in .env or CasaOS environment settings."
        )
    return PasswordHasher().hash(plain_password)


def ensure_server_layout(server_data_dir: Path) -> None:
    """Ensure Crafty-style organized folders exist and are not symlinks."""
    server_data_dir.mkdir(parents=True, exist_ok=True)
    for dirname in (*STRUCTURAL_DIRS, INTERNAL_DIR_NAME):
        entry = server_data_dir / dirname
        if entry.is_symlink():
            raise RuntimeError(f"Required directory '{dirname}' must not be a symbolic link.")
        entry.mkdir(parents=True, exist_ok=True)


def validate_world_dir(server_data_dir: Path, raw_world: str) -> str:
    """Validate that world_dir is a safe relative directory inside server_data_dir."""
    if not isinstance(raw_world, str):
        raise SecurityValidationError("World directory must be a string.")
    cleaned_world = raw_world.strip().rstrip("/")
    if not cleaned_world:
        raise SecurityValidationError("World directory must not be empty.")
    top_segment = cleaned_world.split("/")[0]
    if top_segment in FORBIDDEN_WORLD_TOP_DIRS:
        raise SecurityValidationError(
            "World directory cannot point to backups, logs, plugins, configs, or internal storage."
        )
    resolve_confined_path(
        server_data_dir,
        cleaned_world,
        allow_root=False,
        must_exist=False,
        forbid_internal=True,
    )
    return cleaned_world


def load_config(*, scrub_env: bool = True) -> AppConfig:
    """Load and validate configuration from process environment variables."""
    server_data_dir = Path(os.environ.get("SERVER_DATA_DIR", "/server-data")).expanduser()
    ensure_server_layout(server_data_dir)
    resolved_data_dir = server_data_dir.resolve()

    env_hash = os.environ.get("ADMIN_PASSWORD_HASH", "").strip()
    if env_hash:
        if not env_hash.startswith("$argon2"):
            raise RuntimeError(
                "ADMIN_PASSWORD_HASH must be a valid Argon2 hash starting with '$argon2'."
            )
        admin_password_hash = env_hash
    else:
        raw_password = os.environ.get("ADMIN_PASSWORD", "")
        admin_password_hash = hash_admin_password(raw_password)

    raw_secret = os.environ.get("SECRET_KEY", "").strip()
    if not raw_secret or raw_secret.lower().startswith("change-me") or len(raw_secret) < 32:
        secret_key = secrets.token_urlsafe(48)
        ephemeral_secret_key = True
        logger.warning(
            "SECRET_KEY is unset, short (<32 chars), or a placeholder. Generated an ephemeral key; "
            "active sessions will reset when the container restarts."
        )
    else:
        secret_key = raw_secret
        ephemeral_secret_key = False

    if scrub_env:
        for secret_var in ("ADMIN_PASSWORD", "ADMIN_PASSWORD_HASH", "SECRET_KEY"):
            os.environ.pop(secret_var, None)

    raw_allowed = os.environ.get("ALLOWED_EXECUTABLES", DEFAULT_ALLOWED_EXECUTABLES)
    allowed = frozenset(item.strip() for item in raw_allowed.split(",") if item.strip())
    if not allowed:
        allowed = frozenset({"java"})

    memory_min = validate_memory_spec(os.environ.get("MEMORY_MIN", DEFAULT_MEMORY_MIN), default=DEFAULT_MEMORY_MIN)
    memory_max = validate_memory_spec(os.environ.get("MEMORY_MAX", DEFAULT_MEMORY_MAX), default=DEFAULT_MEMORY_MAX)
    if memory_spec_to_mb(memory_min) > memory_spec_to_mb(memory_max):
        raise RuntimeError(f"MEMORY_MIN ({memory_min}) must not exceed MEMORY_MAX ({memory_max}).")

    game_port = _parse_int(os.environ.get("GAME_PORT"), DEFAULT_GAME_PORT, 1024, 65535)

    env_start_cmd = os.environ.get("START_COMMAND", "").strip()
    default_start_command = (
        env_start_cmd
        if env_start_cmd
        else build_default_start_command(memory_min=memory_min, memory_max=memory_max, game_port=game_port)
    )
    raw_stop_cmd = os.environ.get("STOP_COMMAND", DEFAULT_STOP_COMMAND)
    default_stop_command = sanitize_console_input(raw_stop_cmd, max_length=128) if raw_stop_cmd.strip() else DEFAULT_STOP_COMMAND

    raw_world_dir = os.environ.get("WORLD_DIR", DEFAULT_WORLD_DIR)
    default_world_dir = validate_world_dir(resolved_data_dir, raw_world_dir or DEFAULT_WORLD_DIR)

    tailscale_socket = os.environ.get("TAILSCALE_SOCKET", DEFAULT_TAILSCALE_SOCKET).strip() or DEFAULT_TAILSCALE_SOCKET
    ts_hostname = os.environ.get("TS_HOSTNAME", DEFAULT_TS_HOSTNAME).strip() or DEFAULT_TS_HOSTNAME

    return AppConfig(
        server_data_dir=resolved_data_dir,
        admin_password_hash=admin_password_hash,
        secret_key=secret_key,
        ephemeral_secret_key=ephemeral_secret_key,
        mock_server=_parse_bool(os.environ.get("MOCK_SERVER"), default=False),
        default_start_command=default_start_command,
        default_stop_command=default_stop_command,
        default_world_dir=default_world_dir,
        default_graceful_stop_timeout=_parse_int(
            os.environ.get("GRACEFUL_STOP_TIMEOUT"),
            DEFAULT_GRACEFUL_STOP_TIMEOUT,
            5,
            120,
        ),
        allowed_executables=allowed,
        auto_start_server=_parse_bool(os.environ.get("AUTO_START_SERVER"), default=False),
        cookie_secure=_parse_bool(os.environ.get("COOKIE_SECURE"), default=False),
        session_ttl_seconds=_parse_int(
            os.environ.get("SESSION_TTL_SECONDS"),
            DEFAULT_SESSION_TTL_SECONDS,
            300,
            604800,
        ),
        trust_proxy=_parse_bool(os.environ.get("TRUST_PROXY"), default=False),
        memory_min=memory_min,
        memory_max=memory_max,
        game_port=game_port,
        tailscale_socket=tailscale_socket,
        ts_hostname=ts_hostname,
    )


class SettingsStore:
    """Stores editable panel overrides inside ``<server-data>/.hytale-control/settings.json``."""

    def __init__(self, config: AppConfig) -> None:
        self._config = config
        self._internal_dir = config.server_data_dir / INTERNAL_DIR_NAME
        self._settings_path = self._internal_dir / "settings.json"
        ensure_server_layout(config.server_data_dir)

    def _defaults(self) -> dict[str, Any]:
        return {
            "start_command": self._config.default_start_command,
            "stop_command": self._config.default_stop_command,
            "world_dir": self._config.default_world_dir,
            "graceful_stop_timeout": self._config.default_graceful_stop_timeout,
        }

    def _read_overrides(self) -> dict[str, Any]:
        if self._internal_dir.is_symlink() or not self._settings_path.exists() or self._settings_path.is_symlink():
            return {}
        try:
            data = json.loads(self._settings_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            logger.warning("Could not parse settings.json; falling back to environment defaults.")
            return {}
        if not isinstance(data, dict):
            return {}

        validated: dict[str, Any] = {}
        if isinstance(data.get("start_command"), str):
            try:
                validate_start_command(
                    data["start_command"],
                    self._config.server_data_dir,
                    set(self._config.allowed_executables),
                )
                validated["start_command"] = data["start_command"].strip()
            except SecurityValidationError:
                pass
        if isinstance(data.get("stop_command"), str):
            try:
                validated["stop_command"] = sanitize_console_input(data["stop_command"], max_length=128)
            except SecurityValidationError:
                pass
        if isinstance(data.get("world_dir"), str):
            try:
                validated["world_dir"] = validate_world_dir(self._config.server_data_dir, data["world_dir"])
            except SecurityValidationError:
                pass
        timeout = data.get("graceful_stop_timeout")
        if isinstance(timeout, int) and not isinstance(timeout, bool) and 5 <= timeout <= 120:
            validated["graceful_stop_timeout"] = timeout
        return validated

    def _write_overrides(self, overrides: dict[str, Any]) -> None:
        if self._internal_dir.is_symlink():
            raise SecurityValidationError("Internal control directory must not be a symlink.")
        self._internal_dir.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(overrides, indent=2) + "\n"
        fd, tmp_name = tempfile.mkstemp(dir=self._internal_dir, prefix=".settings-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(payload)
            os.chmod(tmp_name, 0o600)
            os.replace(tmp_name, self._settings_path)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def get_effective(self) -> dict[str, Any]:
        """Return merged effective settings (environment defaults + saved overrides)."""
        merged = self._defaults()
        overrides = self._read_overrides()
        merged.update(overrides)
        return {
            **merged,
            "mock_mode": self._config.mock_server,
            "allowed_executables": sorted(self._config.allowed_executables),
            "server_data_dir": "/server-data",
            "memory_min": self._config.memory_min,
            "memory_max": self._config.memory_max,
            "game_port": self._config.game_port,
            "ts_hostname": self._config.ts_hostname,
            "has_overrides": bool(overrides),
        }

    def update(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Validate and persist only changed override fields."""
        defaults = self._defaults()
        new_overrides = self._read_overrides()

        if "start_command" in payload:
            raw_cmd = payload["start_command"]
            validate_start_command(
                raw_cmd,
                self._config.server_data_dir,
                set(self._config.allowed_executables),
            )
            cleaned = raw_cmd.strip()
            if cleaned == defaults["start_command"]:
                new_overrides.pop("start_command", None)
            else:
                new_overrides["start_command"] = cleaned

        if "stop_command" in payload:
            cleaned = sanitize_console_input(payload["stop_command"], max_length=128)
            if cleaned == defaults["stop_command"]:
                new_overrides.pop("stop_command", None)
            else:
                new_overrides["stop_command"] = cleaned

        if "world_dir" in payload:
            cleaned_world = validate_world_dir(self._config.server_data_dir, payload["world_dir"])
            if cleaned_world == defaults["world_dir"]:
                new_overrides.pop("world_dir", None)
            else:
                new_overrides["world_dir"] = cleaned_world

        if "graceful_stop_timeout" in payload:
            timeout = payload["graceful_stop_timeout"]
            if isinstance(timeout, bool) or not isinstance(timeout, int):
                raise SecurityValidationError("Graceful stop timeout must be an integer.")
            if not (5 <= timeout <= 120):
                raise SecurityValidationError("Graceful stop timeout must be between 5 and 120 seconds.")
            if timeout == defaults["graceful_stop_timeout"]:
                new_overrides.pop("graceful_stop_timeout", None)
            else:
                new_overrides["graceful_stop_timeout"] = timeout

        if new_overrides:
            self._write_overrides(new_overrides)
        elif self._settings_path.exists() and not self._settings_path.is_symlink():
            self._settings_path.unlink()
        return self.get_effective()

    def reset(self) -> dict[str, Any]:
        """Remove saved overrides and revert to environment variable defaults."""
        if self._settings_path.exists() and not self._settings_path.is_symlink():
            self._settings_path.unlink()
        return self.get_effective()
