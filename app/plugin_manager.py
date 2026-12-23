"""Plugin & mod manager confined strictly inside /server-data/plugins."""

from __future__ import annotations

import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.security import SecurityValidationError, resolve_confined_path, validate_plugin_filename

MAX_PLUGIN_SIZE_BYTES = 100 * 1024 * 1024  # 100 MiB
_CHUNK_SIZE = 1024 * 1024


class PluginManager:
    """Lists, toggles (.disabled), uploads, and deletes plugins inside plugins/."""

    def __init__(self, server_data_dir: Path) -> None:
        self._base_dir = Path(os.path.realpath(server_data_dir))
        self._plugins_dir = self._base_dir / "plugins"
        if self._plugins_dir.is_symlink():
            raise SecurityValidationError("plugins directory must not be a symlink.")
        self._plugins_dir.mkdir(parents=True, exist_ok=True)

    def _ensure_plugins_dir(self) -> None:
        if self._plugins_dir.is_symlink():
            raise SecurityValidationError("plugins directory must not be a symlink.")
        self._plugins_dir.mkdir(parents=True, exist_ok=True)

    def list_plugins(self) -> list[dict[str, Any]]:
        """List plugin archives (.jar/.zip and .disabled variants) without following symlinks."""
        self._ensure_plugins_dir()
        items: list[dict[str, Any]] = []
        for entry in self._plugins_dir.iterdir():
            if entry.is_symlink() or not entry.is_file():
                continue
            try:
                safe_name = validate_plugin_filename(entry.name)
                stat = entry.stat()
            except (SecurityValidationError, OSError):
                continue

            enabled = not safe_name.lower().endswith(".disabled")
            display_name = safe_name[:-9] if not enabled else safe_name
            items.append(
                {
                    "filename": safe_name,
                    "name": display_name,
                    "enabled": enabled,
                    "size_bytes": stat.st_size,
                    "modified": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
                }
            )

        items.sort(key=lambda item: item["name"].lower())
        return items

    def toggle_plugin(self, filename: str, enabled: bool) -> dict[str, Any]:
        """Enable or disable a plugin by toggling the '.disabled' suffix."""
        self._ensure_plugins_dir()
        safe_name = validate_plugin_filename(filename)
        source = resolve_confined_path(
            self._plugins_dir,
            safe_name,
            allow_root=False,
            must_exist=True,
            forbid_internal=True,
        )
        if not source.is_file():
            raise FileNotFoundError("Plugin file not found.")

        currently_enabled = not safe_name.lower().endswith(".disabled")
        if currently_enabled == enabled:
            stat = source.stat()
            return {
                "filename": source.name,
                "name": source.name[:-9] if not enabled else source.name,
                "enabled": enabled,
                "size_bytes": stat.st_size,
                "modified": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
            }

        target_name = safe_name[:-9] if enabled else f"{safe_name}.disabled"
        target_name = validate_plugin_filename(target_name)
        target = resolve_confined_path(
            self._plugins_dir,
            target_name,
            allow_root=False,
            must_exist=False,
            forbid_internal=True,
        )
        if target.exists():
            raise FileExistsError(f"A plugin named '{target_name}' already exists.")

        os.replace(source, target)
        stat = target.stat()
        return {
            "filename": target.name,
            "name": target.name[:-9] if not enabled else target.name,
            "enabled": enabled,
            "size_bytes": stat.st_size,
            "modified": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
        }

    async def upload_plugin(self, raw_filename: str, upload_file: Any) -> dict[str, Any]:
        """Stream a new .jar or .zip plugin archive into /server-data/plugins."""
        self._ensure_plugins_dir()
        safe_name = validate_plugin_filename(raw_filename or "")
        if safe_name.lower().endswith(".disabled"):
            raise SecurityValidationError("Upload .jar or .zip files without the .disabled suffix.")

        dest = self._plugins_dir / safe_name
        if dest.is_symlink():
            raise SecurityValidationError("Symbolic links are not permitted.")
        if dest.exists() and dest.is_dir():
            raise SecurityValidationError("Destination path is a directory.")

        fd, tmp_name = tempfile.mkstemp(dir=self._plugins_dir, prefix=".plugin-", suffix=".tmp")
        total = 0
        try:
            with os.fdopen(fd, "wb") as handle:
                while True:
                    chunk = await upload_file.read(_CHUNK_SIZE)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_PLUGIN_SIZE_BYTES:
                        raise ValueError("Plugin archive exceeds the 100 MiB size limit.")
                    handle.write(chunk)
            os.chmod(tmp_name, 0o644)
            os.replace(tmp_name, dest)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

        stat = dest.stat()
        return {
            "filename": dest.name,
            "name": dest.name,
            "enabled": True,
            "size_bytes": stat.st_size,
            "modified": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
        }

    def delete_plugin(self, filename: str) -> None:
        """Delete a plugin archive from /server-data/plugins."""
        self._ensure_plugins_dir()
        safe_name = validate_plugin_filename(filename)
        target = resolve_confined_path(
            self._plugins_dir,
            safe_name,
            allow_root=False,
            must_exist=True,
            forbid_internal=True,
        )
        if not target.is_file():
            raise FileNotFoundError("Plugin file not found.")
        target.unlink()
