"""One-click timestamped .zip backup manager for the Hytale world directory."""

from __future__ import annotations

import asyncio
import logging
import os
import secrets
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.config import validate_world_dir
from app.security import SecurityValidationError, resolve_confined_path, validate_backup_filename

logger = logging.getLogger(__name__)


class BackupConflictError(RuntimeError):
    """Raised when a backup operation is already in progress."""


class BackupManager:
    """Creates, lists, resolves, and deletes timestamped world backup archives."""

    def __init__(self, server_data_dir: Path) -> None:
        self._base_dir = Path(os.path.realpath(server_data_dir))
        self._backups_dir = self._base_dir / "backups"
        if self._backups_dir.is_symlink():
            raise SecurityValidationError("backups directory must not be a symlink.")
        self._backups_dir.mkdir(parents=True, exist_ok=True)
        self._lock = asyncio.Lock()

    def _ensure_backups_dir(self) -> None:
        if self._backups_dir.is_symlink():
            raise SecurityValidationError("backups directory must not be a symlink.")
        self._backups_dir.mkdir(parents=True, exist_ok=True)

    def list_backups(self) -> list[dict[str, Any]]:
        """List existing validated backup archives sorted newest-first."""
        self._ensure_backups_dir()
        items: list[dict[str, Any]] = []

        for entry in self._backups_dir.iterdir():
            if entry.is_symlink() or not entry.is_file():
                continue
            try:
                safe_name = validate_backup_filename(entry.name)
                stat = entry.stat()
            except (SecurityValidationError, OSError):
                continue
            items.append(
                {
                    "filename": safe_name,
                    "size_bytes": stat.st_size,
                    "created_at": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
                }
            )

        items.sort(key=lambda item: item["created_at"], reverse=True)
        return items

    def _build_zip(self, world_path: Path, world_rel: str, destination: Path) -> dict[str, Any]:
        fd, tmp_name = tempfile.mkstemp(dir=self._backups_dir, prefix=".backup-", suffix=".tmp")
        os.close(fd)
        tmp_path = Path(tmp_name)
        root_arc_prefix = Path(world_rel).name
        try:
            with zipfile.ZipFile(
                tmp_path, mode="w", compression=zipfile.ZIP_DEFLATED, allowZip64=True
            ) as zf:
                for root, dirs, files in os.walk(world_path, topdown=True, followlinks=False):
                    root_path = Path(root)

                    safe_dirs: list[str] = []
                    for dirname in sorted(dirs):
                        dir_path = root_path / dirname
                        if dir_path.is_symlink():
                            logger.warning("Skipping symlink directory during backup: %s", dirname)
                            continue
                        safe_dirs.append(dirname)
                    dirs[:] = safe_dirs

                    for filename in sorted(files):
                        file_path = root_path / filename
                        if file_path.is_symlink():
                            logger.warning("Skipping symlink file during backup: %s", filename)
                            continue
                        if not file_path.is_file():
                            continue
                        rel_inside_world = file_path.relative_to(world_path)
                        arcname = (Path(root_arc_prefix) / rel_inside_world).as_posix()
                        try:
                            zf.write(file_path, arcname=arcname)
                        except FileNotFoundError:
                            logger.warning("File disappeared during backup: %s", arcname)
                            continue

            os.chmod(tmp_path, 0o644)
            os.replace(tmp_path, destination)
            stat = destination.stat()
            return {
                "filename": destination.name,
                "size_bytes": stat.st_size,
                "created_at": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
            }
        except Exception:
            try:
                if tmp_path.exists():
                    tmp_path.unlink()
            except OSError:
                pass
            raise

    async def create_backup(self, world_dir_rel: str) -> dict[str, Any]:
        """Create a timestamped .zip backup of the configured world directory."""
        if self._lock.locked():
            raise BackupConflictError("A backup is already in progress.")

        async with self._lock:
            self._ensure_backups_dir()
            cleaned = validate_world_dir(self._base_dir, world_dir_rel)
            world_path = resolve_confined_path(
                self._base_dir,
                cleaned,
                allow_root=False,
                must_exist=True,
                forbid_internal=True,
            )
            if not world_path.is_dir():
                raise NotADirectoryError("Configured world path is not a directory.")

            timestamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
            suffix = secrets.token_hex(2)
            filename = f"world-backup-{timestamp}-{suffix}.zip"
            destination = self._backups_dir / filename
            return await asyncio.to_thread(self._build_zip, world_path, cleaned, destination)

    def get_backup_path(self, filename: str) -> Path:
        """Validate and resolve a backup archive strictly inside backups/."""
        self._ensure_backups_dir()
        safe_name = validate_backup_filename(filename)
        target = resolve_confined_path(
            self._backups_dir,
            safe_name,
            allow_root=False,
            must_exist=True,
            forbid_internal=True,
        )
        if not target.is_file():
            raise FileNotFoundError("Backup file not found.")
        return target

    def delete_backup(self, filename: str) -> None:
        """Safely delete a validated backup archive."""
        target = self.get_backup_path(filename)
        target.unlink()
