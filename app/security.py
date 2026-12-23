"""Security utilities: path confinement, command validation, and sanitization."""

from __future__ import annotations

import os
import re
import shlex
from pathlib import Path

INTERNAL_DIR_NAME = ".hytale-control"

_FORBIDDEN_CMD_CHARS = ("\x00", "\r", "\n", ";", "|", "&", "`", "$", ">", "<")

_FORBIDDEN_JVM_PREFIXES = (
    "-XX:OnError",
    "-XX:OnOutOfMemoryError",
    "-XX:Flags",
    "-XX:VMOptionsFile",
    "-javaagent:",
    "-agentlib:",
    "-agentpath:",
)

_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_BACKUP_FILENAME_RE = re.compile(r"^world-backup-\d{8}-\d{6}(?:-[a-f0-9]{4})?\.zip$")
# Disallow leading '-' (prevents flag injection) and allow UUIDs up to 36 chars.
_PLAYER_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{1,35}$")
_REASON_RE = re.compile(r"^(?!-)[A-Za-z0-9 _.,!?'-]{0,120}$")
_FOLDER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._()-]{0,99}$")
_UPLOAD_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._()+[\]-]{0,127}$")
_PLUGIN_FILENAME_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9 ._()+[\]-]{0,120}\.(?:jar|zip)(?:\.disabled)?$",
    re.IGNORECASE,
)
_MEMORY_SPEC_RE = re.compile(r"^([1-9]\d{0,4})([MG])$", re.IGNORECASE)
_ANSI_ESCAPE_RE = re.compile(
    r"(?:\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_])"
)


class SecurityValidationError(ValueError):
    """Raised when user input violates a security boundary."""


def resolve_confined_path(
    base_dir: Path,
    relative_path: str,
    *,
    allow_root: bool = False,
    must_exist: bool = False,
    forbid_internal: bool = True,
) -> Path:
    """Resolve a user-supplied relative path strictly inside ``base_dir``.

    Rejects absolute paths, traversal segments, backslashes, null bytes,
    internal control metadata, and any symbolic link along the path or at the
    target.
    """
    if not isinstance(relative_path, str):
        raise SecurityValidationError("Path must be a string.")

    if "\x00" in relative_path:
        raise SecurityValidationError("Path contains invalid null byte.")

    if "\\" in relative_path:
        raise SecurityValidationError("Backslashes are not permitted in paths.")

    if relative_path.startswith("/") or _WINDOWS_DRIVE_RE.match(relative_path):
        raise SecurityValidationError("Absolute paths are not permitted.")

    stripped = relative_path.strip()
    if stripped == "":
        if allow_root:
            return Path(os.path.realpath(base_dir))
        raise SecurityValidationError("Path must not be empty.")

    raw_parts = stripped.split("/")
    clean_parts: list[str] = []
    for part in raw_parts:
        if part == "":
            raise SecurityValidationError("Empty path segment is not permitted.")
        if part in (".", ".."):
            raise SecurityValidationError("Path traversal segments are not permitted.")
        if forbid_internal and part == INTERNAL_DIR_NAME:
            raise SecurityValidationError("Access to internal control directory is forbidden.")
        clean_parts.append(part)

    real_base = os.path.realpath(base_dir)
    current = Path(real_base)

    for part in clean_parts:
        current = current / part
        if current.is_symlink():
            raise SecurityValidationError("Symbolic links are not permitted.")

    real_target = os.path.realpath(current)
    try:
        common = os.path.commonpath([real_base, real_target])
    except ValueError as exc:
        raise SecurityValidationError("Path escapes allowed directory.") from exc

    if common != real_base:
        raise SecurityValidationError("Path escapes allowed directory.")

    if not allow_root and real_target == real_base:
        raise SecurityValidationError("Target path must refer to a child entry.")

    if must_exist and not os.path.exists(real_target):
        raise FileNotFoundError("Requested path does not exist.")

    return Path(real_target)


def validate_start_command(
    command: str,
    server_data_dir: Path,
    allowed_executables: set[str],
) -> list[str]:
    """Validate and split a server launch command without using a shell."""
    if not isinstance(command, str):
        raise SecurityValidationError("Start command must be a string.")

    cleaned = command.strip()
    if not cleaned:
        raise SecurityValidationError("Start command must not be empty.")
    if len(cleaned) > 1024:
        raise SecurityValidationError("Start command exceeds maximum length of 1024 characters.")

    for ch in _FORBIDDEN_CMD_CHARS:
        if ch in cleaned:
            raise SecurityValidationError(
                "Start command contains forbidden shell metacharacters or control characters."
            )

    try:
        argv = shlex.split(cleaned, posix=True)
    except ValueError as exc:
        raise SecurityValidationError("Start command has unbalanced quotes.") from exc

    if not argv:
        raise SecurityValidationError("Start command must contain an executable.")

    executable = argv[0]
    if "/" in executable:
        real_base = os.path.realpath(server_data_dir)
        base_prefix = real_base.rstrip("/") + "/"
        raw_base_prefix = str(server_data_dir).rstrip("/") + "/"

        if executable.startswith("./"):
            rel = executable[2:]
        elif executable.startswith(base_prefix):
            rel = executable[len(base_prefix) :]
        elif executable.startswith(raw_base_prefix):
            rel = executable[len(raw_base_prefix) :]
        else:
            raise SecurityValidationError(
                "Executable paths must reside inside the server data directory."
            )

        resolved_exec = resolve_confined_path(
            server_data_dir,
            rel,
            allow_root=False,
            must_exist=False,
            forbid_internal=True,
        )
        argv[0] = str(resolved_exec)
    else:
        if executable not in allowed_executables:
            allowed_list = ", ".join(sorted(allowed_executables)) or "(none)"
            raise SecurityValidationError(
                f"Executable '{executable}' is not allowed. Permitted: {allowed_list}."
            )

    # Apply JVM option hardening regardless of whether java was invoked by bare
    # name or path-qualified executable, and block @argfile expansion.
    exec_basename = Path(argv[0]).name.lower()
    if exec_basename.startswith("java"):
        for arg in argv[1:]:
            if arg.startswith("@"):
                raise SecurityValidationError("Java @argfile expansion is not permitted.")
            lower_arg = arg.lower()
            for prefix in _FORBIDDEN_JVM_PREFIXES:
                if lower_arg.startswith(prefix.lower()):
                    raise SecurityValidationError(f"JVM option '{prefix}' is not permitted.")

    return argv


def sanitize_console_input(raw_command: str, max_length: int = 512) -> str:
    """Validate and sanitize a single-line console command sent to stdin."""
    if not isinstance(raw_command, str):
        raise SecurityValidationError("Command must be a string.")

    cleaned = raw_command.strip()
    if not cleaned:
        raise SecurityValidationError("Command must not be empty.")
    if len(cleaned) > max_length:
        raise SecurityValidationError(f"Command exceeds maximum length of {max_length} characters.")

    for ch in cleaned:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            raise SecurityValidationError("Command contains forbidden control characters.")

    return cleaned


def validate_backup_filename(filename: str) -> str:
    """Validate that a backup filename strictly matches the generated format."""
    if not isinstance(filename, str) or not _BACKUP_FILENAME_RE.fullmatch(filename):
        raise SecurityValidationError("Invalid backup filename.")
    return filename


def validate_player_name(name: str) -> str:
    """Validate a player username or UUID safe for console commands."""
    if not isinstance(name, str):
        raise SecurityValidationError("Player name must be a string.")
    cleaned = name.strip()
    if ".." in cleaned or not _PLAYER_NAME_RE.fullmatch(cleaned):
        raise SecurityValidationError(
            "Player name must be 2-36 characters (letters, digits, '_', '.', '-')."
        )
    return cleaned


def validate_reason(reason: str | None) -> str:
    """Validate an optional kick/ban reason string."""
    if reason is None:
        return ""
    if not isinstance(reason, str):
        raise SecurityValidationError("Reason must be a string.")
    cleaned = reason.strip()
    if not _REASON_RE.fullmatch(cleaned):
        raise SecurityValidationError(
            "Reason may contain up to 120 safe characters and must not start with '-'."
        )
    return cleaned


def validate_folder_name(name: str) -> str:
    """Validate a single new folder name (no path separators or hidden names)."""
    if not isinstance(name, str):
        raise SecurityValidationError("Folder name must be a string.")
    cleaned = name.strip()
    if (
        not cleaned
        or "/" in cleaned
        or "\\" in cleaned
        or ".." in cleaned
        or cleaned == INTERNAL_DIR_NAME
        or not _FOLDER_NAME_RE.fullmatch(cleaned)
    ):
        raise SecurityValidationError("Invalid folder name.")
    return cleaned


def validate_upload_filename(filename: str) -> str:
    """Validate a single uploaded filename (no path separators, traversal, or leading dot)."""
    if not isinstance(filename, str):
        raise SecurityValidationError("Filename must be a string.")
    cleaned = filename.strip()
    if (
        not cleaned
        or "/" in cleaned
        or "\\" in cleaned
        or ".." in cleaned
        or cleaned.startswith(".")
        or Path(cleaned).name != cleaned
        or not _UPLOAD_FILENAME_RE.fullmatch(cleaned)
    ):
        raise SecurityValidationError("Invalid upload filename.")
    return cleaned


def validate_plugin_filename(filename: str) -> str:
    """Validate a plugin archive filename (.jar/.zip, optionally .disabled)."""
    if not isinstance(filename, str):
        raise SecurityValidationError("Plugin filename must be a string.")
    cleaned = filename.strip()
    if (
        not cleaned
        or "/" in cleaned
        or "\\" in cleaned
        or ".." in cleaned
        or Path(cleaned).name != cleaned
        or not _PLUGIN_FILENAME_RE.fullmatch(cleaned)
    ):
        raise SecurityValidationError(
            "Invalid plugin filename. Only .jar or .zip files (optionally .disabled) are allowed."
        )
    return cleaned


def validate_memory_spec(value: str, *, default: str = "4G") -> str:
    """Validate a positive JVM heap memory specification such as 512M or 4G."""
    if not isinstance(value, str) or not value.strip():
        return default
    cleaned = value.strip().upper()
    if not _MEMORY_SPEC_RE.fullmatch(cleaned):
        raise RuntimeError(f"Invalid memory specification: {value!r} (expected e.g. 512M or 4G).")
    return cleaned


def memory_spec_to_mb(value: str) -> int:
    """Convert a validated memory spec (e.g., 4G, 512M) into megabytes."""
    match = _MEMORY_SPEC_RE.fullmatch(value.strip().upper())
    if not match:
        raise RuntimeError(f"Invalid memory specification: {value!r}")
    amount = int(match.group(1))
    return amount * 1024 if match.group(2) == "G" else amount


def strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences from console log output."""
    return _ANSI_ESCAPE_RE.sub("", text)
