"""Crafty-style organized file manager & validated config editor for /server-data."""

from __future__ import annotations

import json
import os
import re
import tempfile
import tomllib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from app.config import STRUCTURAL_DIRS
from app.security import (
    INTERNAL_DIR_NAME,
    SecurityValidationError,
    resolve_confined_path,
    validate_folder_name,
    validate_upload_filename,
)

EDITABLE_EXTENSIONS = frozenset(
    {
        ".json",
        ".properties",
        ".cfg",
        ".conf",
        ".txt",
        ".yml",
        ".yaml",
        ".toml",
        ".ini",
        ".options",
        ".log",
    }
)
WRITABLE_CONFIG_EXTENSIONS = EDITABLE_EXTENSIONS - {".log"}
MAX_FILE_SIZE_BYTES = 1 * 1024 * 1024  # 1 MiB for in-browser editing
MAX_UPLOAD_SIZE_BYTES = 100 * 1024 * 1024  # 100 MiB for uploads
MAX_LISTED_FILES = 500
MAX_BROWSE_ENTRIES = 500
MAX_WALK_DEPTH = 5
EXCLUDED_LIST_DIRS = frozenset({"backups", INTERNAL_DIR_NAME, ".cache", "logs"})
PROTECTED_FILES = frozenset({"logs/panel.log", "logs/server.log"})
_PROP_KEY_RE = re.compile(r"^[A-Za-z0-9_.\-]+$")
_UPLOAD_CHUNK_SIZE = 1024 * 1024


class _NoAliasSafeLoader(yaml.SafeLoader):
    """YAML SafeLoader that rejects anchors and aliases to prevent billion-laughs DoS."""

    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            raise yaml.YAMLError("YAML aliases are not permitted.")
        return super().compose_node(parent, index)


def validate_config_syntax(suffix: str, content: str) -> None:
    """Validate structured config syntax before writing to disk."""
    ext = suffix.lower()
    if ext == ".json":
        try:
            json.loads(content)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"Invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}"
            ) from exc
    elif ext in (".yml", ".yaml"):
        try:
            yaml.load(content, Loader=_NoAliasSafeLoader)
        except yaml.YAMLError as exc:
            raise ValueError(f"Invalid YAML syntax: {exc}") from exc
    elif ext == ".toml":
        try:
            tomllib.loads(content)
        except tomllib.TOMLDecodeError as exc:
            raise ValueError(f"Invalid TOML syntax: {exc}") from exc
    elif ext == ".properties":
        for line_no, raw_line in enumerate(content.splitlines(), start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("!"):
                continue
            sep_idx = -1
            for candidate in ("=", ":"):
                pos = stripped.find(candidate)
                if pos != -1 and (sep_idx == -1 or pos < sep_idx):
                    sep_idx = pos
            if sep_idx == -1:
                raise ValueError(
                    f"Invalid .properties entry at line {line_no}: expected 'key=value'."
                )
            key = stripped[:sep_idx].strip()
            if not _PROP_KEY_RE.fullmatch(key):
                raise ValueError(f"Invalid property key '{key}' at line {line_no}.")


class FileManager:
    """Confined Crafty-style file browser, uploader, downloader, and config editor."""

    def __init__(self, server_data_dir: Path) -> None:
        self._base_dir = Path(os.path.realpath(server_data_dir))
        for dirname in STRUCTURAL_DIRS:
            entry = self._base_dir / dirname
            if entry.is_symlink():
                raise SecurityValidationError(f"Required directory '{dirname}' must not be a symlink.")
            entry.mkdir(parents=True, exist_ok=True)

    def _count_direct_children(self, directory: Path) -> int:
        if not directory.is_dir() or directory.is_symlink():
            return 0
        try:
            return sum(
                1
                for entry in directory.iterdir()
                if entry.name != INTERNAL_DIR_NAME and not entry.is_symlink()
            )
        except OSError:
            return 0

    def browse(self, rel_dir: str = "") -> dict[str, Any]:
        """Browse a confined directory inside /server-data with quick-jump section counts."""
        cleaned = (rel_dir or "").strip()
        target = resolve_confined_path(
            self._base_dir,
            cleaned,
            allow_root=True,
            must_exist=True,
            forbid_internal=True,
        )
        if not target.is_dir():
            raise NotADirectoryError("Requested path is not a directory.")

        raw_entries = [e for e in target.iterdir() if e.name != INTERNAL_DIR_NAME and not e.is_symlink()]
        raw_entries.sort(key=lambda p: (not p.is_dir(), p.name.lower()))

        entries: list[dict[str, Any]] = []
        for entry in raw_entries[:MAX_BROWSE_ENTRIES]:
            try:
                stat = entry.stat()
            except OSError:
                continue
            rel = entry.relative_to(self._base_dir).as_posix()
            is_dir = entry.is_dir()
            suffix = entry.suffix.lower() if not is_dir else ""
            top_part = rel.split("/")[0]
            editable = (
                not is_dir
                and top_part != "backups"
                and suffix in EDITABLE_EXTENSIONS
                and stat.st_size <= MAX_FILE_SIZE_BYTES
            )
            entries.append(
                {
                    "name": entry.name,
                    "path": rel,
                    "is_dir": is_dir,
                    "size": 0 if is_dir else stat.st_size,
                    "modified": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
                    "extension": suffix,
                    "editable": editable,
                }
            )

        current_rel = "" if target == self._base_dir else target.relative_to(self._base_dir).as_posix()
        breadcrumbs: list[dict[str, str]] = [{"name": "server-data", "path": ""}]
        if current_rel:
            accum: list[str] = []
            for part in current_rel.split("/"):
                accum.append(part)
                breadcrumbs.append({"name": part, "path": "/".join(accum)})

        sections = [
            {
                "name": name,
                "label": name.capitalize(),
                "path": name,
                "count": self._count_direct_children(self._base_dir / name),
            }
            for name in STRUCTURAL_DIRS
        ]

        return {
            "current_path": current_rel,
            "breadcrumbs": breadcrumbs,
            "sections": sections,
            "entries": entries,
        }

    def list_files(self) -> list[dict[str, Any]]:
        """List editable config files inside server_data_dir without following symlinks."""
        results: list[dict[str, Any]] = []
        base_depth = len(self._base_dir.parts)

        for root, dirs, files in os.walk(self._base_dir, topdown=True, followlinks=False):
            root_path = Path(root)
            depth = len(root_path.parts) - base_depth

            if depth == 0:
                dirs[:] = sorted(
                    d
                    for d in dirs
                    if d not in EXCLUDED_LIST_DIRS and not (root_path / d).is_symlink()
                )
            elif depth >= MAX_WALK_DEPTH:
                dirs[:] = []
            else:
                dirs[:] = sorted(
                    d
                    for d in dirs
                    if d != INTERNAL_DIR_NAME and not (root_path / d).is_symlink()
                )

            for filename in sorted(files):
                if len(results) >= MAX_LISTED_FILES:
                    break
                full_path = root_path / filename
                if full_path.is_symlink():
                    continue
                if full_path.suffix.lower() not in WRITABLE_CONFIG_EXTENSIONS:
                    continue
                try:
                    stat = full_path.stat()
                except OSError:
                    continue
                if not full_path.is_file() or stat.st_size > MAX_FILE_SIZE_BYTES:
                    continue

                rel = full_path.relative_to(self._base_dir).as_posix()
                results.append(
                    {
                        "path": rel,
                        "size": stat.st_size,
                        "modified": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
                    }
                )

            if len(results) >= MAX_LISTED_FILES:
                break

        results.sort(key=lambda item: item["path"].lower())
        return results

    def read_file(self, rel_path: str) -> dict[str, Any]:
        """Read a UTF-8 config or log file strictly confined to server_data_dir."""
        cleaned = rel_path.strip()
        if not cleaned:
            raise SecurityValidationError("File path must not be empty.")
        top_part = cleaned.split("/")[0]
        if top_part in ("backups", INTERNAL_DIR_NAME):
            raise SecurityValidationError(f"Reading files inside '{top_part}' in the editor is not permitted.")
        suffix = Path(cleaned).suffix.lower()
        if suffix not in EDITABLE_EXTENSIONS:
            raise SecurityValidationError(
                f"File type '{suffix or '(none)'}' is not permitted in the editor."
            )

        target = resolve_confined_path(
            self._base_dir,
            cleaned,
            allow_root=False,
            must_exist=True,
            forbid_internal=True,
        )
        if not target.is_file():
            raise SecurityValidationError("Target path is not a regular file.")

        stat = target.stat()
        if stat.st_size > MAX_FILE_SIZE_BYTES:
            raise ValueError("File exceeds maximum viewable size of 1 MiB.")

        try:
            content = target.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("File is not valid UTF-8 text.") from exc

        rel = target.relative_to(self._base_dir).as_posix()
        return {
            "path": rel,
            "content": content,
            "size": stat.st_size,
            "readonly": suffix == ".log" or top_part == "logs",
            "modified": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
        }

    def write_file(self, rel_path: str, content: str) -> dict[str, Any]:
        """Validate syntax and atomically save UTF-8 content to a confined config file."""
        if not isinstance(content, str):
            raise ValueError("File content must be a string.")

        cleaned = rel_path.strip()
        if not cleaned:
            raise SecurityValidationError("File path must not be empty.")
        top_part = cleaned.split("/")[0]
        if top_part in ("backups", "logs", INTERNAL_DIR_NAME):
            raise SecurityValidationError(f"Editing files inside '{top_part}' is not permitted.")

        suffix = Path(cleaned).suffix.lower()
        if suffix not in WRITABLE_CONFIG_EXTENSIONS:
            raise SecurityValidationError(
                f"File type '{suffix or '(none)'}' is not editable."
            )

        target = resolve_confined_path(
            self._base_dir,
            cleaned,
            allow_root=False,
            must_exist=False,
            forbid_internal=True,
        )
        if not target.parent.is_dir():
            raise FileNotFoundError("Parent directory does not exist.")
        if target.exists() and not target.is_file():
            raise SecurityValidationError("Target path is not a regular file.")

        encoded = content.encode("utf-8")
        if len(encoded) > MAX_FILE_SIZE_BYTES:
            raise ValueError("File content exceeds maximum allowed size of 1 MiB.")

        validate_config_syntax(suffix, content)

        fd, tmp_name = tempfile.mkstemp(dir=target.parent, prefix=".edit-", suffix=".tmp")
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(encoded)
            os.chmod(tmp_name, 0o644)
            os.replace(tmp_name, target)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

        stat = target.stat()
        return {
            "path": target.relative_to(self._base_dir).as_posix(),
            "size": stat.st_size,
            "modified": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
        }

    def create_folder(self, parent_rel: str, folder_name: str) -> dict[str, Any]:
        """Create a new subfolder inside a confined parent directory."""
        safe_name = validate_folder_name(folder_name)
        parent_cleaned = (parent_rel or "").strip()
        parent_path = resolve_confined_path(
            self._base_dir,
            parent_cleaned,
            allow_root=True,
            must_exist=True,
            forbid_internal=True,
        )
        if not parent_path.is_dir():
            raise NotADirectoryError("Parent path is not a directory.")

        new_path = parent_path / safe_name
        if new_path.exists() or new_path.is_symlink():
            raise FileExistsError("A file or folder with that name already exists.")
        new_path.mkdir(parents=False, exist_ok=False)

        rel = new_path.relative_to(self._base_dir).as_posix()
        return {"name": safe_name, "path": rel}

    async def save_upload(self, target_dir_rel: str, raw_filename: str, upload_file: Any) -> dict[str, Any]:
        """Stream an uploaded file safely into a confined directory with size enforcement."""
        safe_name = validate_upload_filename(raw_filename or "")
        dir_cleaned = (target_dir_rel or "").strip()
        top_part = dir_cleaned.split("/")[0] if dir_cleaned else ""
        if top_part in (INTERNAL_DIR_NAME, "logs", "backups"):
            raise SecurityValidationError(
                f"Uploading directly into '{top_part}' is not permitted."
            )

        target_dir = resolve_confined_path(
            self._base_dir,
            dir_cleaned,
            allow_root=True,
            must_exist=True,
            forbid_internal=True,
        )
        if not target_dir.is_dir():
            raise NotADirectoryError("Upload destination is not a directory.")

        dest_path = target_dir / safe_name
        if dest_path.is_symlink():
            raise SecurityValidationError("Symbolic links are not permitted.")
        if dest_path.exists() and dest_path.is_dir():
            raise SecurityValidationError("Destination path is a directory.")

        fd, tmp_name = tempfile.mkstemp(dir=target_dir, prefix=".upload-", suffix=".tmp")
        total = 0
        try:
            with os.fdopen(fd, "wb") as handle:
                while True:
                    chunk = await upload_file.read(_UPLOAD_CHUNK_SIZE)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_UPLOAD_SIZE_BYTES:
                        raise ValueError("Uploaded file exceeds the 100 MiB size limit.")
                    handle.write(chunk)
            os.chmod(tmp_name, 0o644)
            os.replace(tmp_name, dest_path)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

        stat = dest_path.stat()
        return {
            "name": dest_path.name,
            "path": dest_path.relative_to(self._base_dir).as_posix(),
            "size": stat.st_size,
            "modified": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
        }

    def get_download_path(self, rel_path: str) -> Path:
        """Resolve a confined regular file path for safe browser download."""
        target = resolve_confined_path(
            self._base_dir,
            rel_path,
            allow_root=False,
            must_exist=True,
            forbid_internal=True,
        )
        if not target.is_file():
            raise SecurityValidationError("Target path is not a regular file.")
        return target

    def delete_entry(self, rel_path: str) -> None:
        """Delete a confined regular file or empty directory (protecting sections and active logs)."""
        cleaned = (rel_path or "").strip()
        if cleaned in STRUCTURAL_DIRS:
            raise SecurityValidationError(f"Top-level folder '{cleaned}' cannot be deleted.")
        if cleaned in PROTECTED_FILES:
            raise SecurityValidationError(f"Active log file '{cleaned}' cannot be deleted.")
        target = resolve_confined_path(
            self._base_dir,
            cleaned,
            allow_root=False,
            must_exist=True,
            forbid_internal=True,
        )
        if target.is_file():
            target.unlink()
        elif target.is_dir():
            if any(target.iterdir()):
                raise ValueError("Directory is not empty. Delete its contents first.")
            target.rmdir()
        else:
            raise SecurityValidationError("Unsupported entry type.")
