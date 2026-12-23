"""Config editor and world backup integration tests."""

from __future__ import annotations

import io
import json
import zipfile

from fastapi.testclient import TestClient

from app.config import AppConfig
from tests.conftest import CSRF_HEADERS


def test_config_editor_list_read_validate_and_save(auth_client: TestClient) -> None:
    files_resp = auth_client.get("/api/files")
    assert files_resp.status_code == 200
    paths = [item["path"] for item in files_resp.json()["files"]]
    assert "configs/config.json" in paths
    assert "configs/server.properties" in paths
    assert "configs/settings.yaml" in paths
    assert "worlds/default/config.json" in paths

    read_resp = auth_client.get("/api/files/content", params={"path": "configs/config.json"})
    assert read_resp.status_code == 200
    parsed = json.loads(read_resp.json()["content"])
    parsed["MaxPlayers"] = 12

    bad_save = auth_client.put(
        "/api/files/content",
        json={"path": "configs/config.json", "content": "{invalid json"},
        headers=CSRF_HEADERS,
    )
    assert bad_save.status_code == 400
    assert "Invalid JSON" in bad_save.json()["detail"]

    good_save = auth_client.put(
        "/api/files/content",
        json={"path": "configs/config.json", "content": json.dumps(parsed, indent=2) + "\n"},
        headers=CSRF_HEADERS,
    )
    assert good_save.status_code == 200

    re_read = auth_client.get("/api/files/content", params={"path": "configs/config.json"}).json()
    assert json.loads(re_read["content"])["MaxPlayers"] == 12


def test_backup_create_skips_symlinks_download_and_delete(
    auth_client: TestClient, test_config: AppConfig
) -> None:
    outside_secret = test_config.server_data_dir.parent / "host-secret.txt"
    outside_secret.write_text("do-not-backup", encoding="utf-8")
    symlink_in_world = test_config.server_data_dir / "worlds" / "escape-link.txt"
    symlink_in_world.symlink_to(outside_secret)

    create_resp = auth_client.post("/api/backups", headers=CSRF_HEADERS)
    assert create_resp.status_code == 201
    backup = create_resp.json()
    filename = backup["filename"]
    assert filename.startswith("world-backup-") and filename.endswith(".zip")

    list_resp = auth_client.get("/api/backups")
    assert list_resp.status_code == 200
    assert any(b["filename"] == filename for b in list_resp.json()["backups"])

    dl_resp = auth_client.get(f"/api/backups/{filename}/download")
    assert dl_resp.status_code == 200
    assert dl_resp.headers["content-type"] == "application/zip"

    with zipfile.ZipFile(io.BytesIO(dl_resp.content), "r") as zf:
        names = zf.namelist()
        assert "worlds/default/config.json" in names
        assert "worlds/escape-link.txt" not in names

    del_resp = auth_client.delete(f"/api/backups/{filename}", headers=CSRF_HEADERS)
    assert del_resp.status_code == 200
    after_list = auth_client.get("/api/backups").json()["backups"]
    assert all(b["filename"] != filename for b in after_list)
