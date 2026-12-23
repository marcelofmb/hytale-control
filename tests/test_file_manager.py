"""Crafty-style file manager, multi-format validation, upload/download/delete tests."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.config import AppConfig
from tests.conftest import CSRF_HEADERS


def test_browse_sections_folder_upload_download_delete(auth_client: TestClient) -> None:
    root = auth_client.get("/api/files/browse", params={"path": ""}).json()
    section_names = [s["name"] for s in root["sections"]]
    assert section_names == ["worlds", "plugins", "configs", "backups", "logs"]

    # Create folder inside worlds/
    mk = auth_client.post(
        "/api/files/folder",
        json={"parent": "worlds", "name": "arena"},
        headers=CSRF_HEADERS,
    )
    assert mk.status_code == 201
    assert mk.json()["path"] == "worlds/arena"

    # Upload file into worlds/arena
    up = auth_client.post(
        "/api/files/upload",
        data={"path": "worlds/arena"},
        files={"file": ("notes.txt", b"arena map notes", "text/plain")},
        headers=CSRF_HEADERS,
    )
    assert up.status_code == 201
    assert up.json()["path"] == "worlds/arena/notes.txt"

    # Download file
    dl = auth_client.get("/api/files/download", params={"path": "worlds/arena/notes.txt"})
    assert dl.status_code == 200
    assert dl.content == b"arena map notes"

    # Cannot delete non-empty folder or protected root section
    assert auth_client.delete("/api/files", params={"path": "worlds/arena"}, headers=CSRF_HEADERS).status_code == 400
    assert auth_client.delete("/api/files", params={"path": "worlds"}, headers=CSRF_HEADERS).status_code == 400

    # Delete file then empty folder
    assert auth_client.delete("/api/files", params={"path": "worlds/arena/notes.txt"}, headers=CSRF_HEADERS).status_code == 200
    assert auth_client.delete("/api/files", params={"path": "worlds/arena"}, headers=CSRF_HEADERS).status_code == 200


def test_config_syntax_validation_yaml_toml_properties(auth_client: TestClient) -> None:
    # YAML valid / invalid
    assert auth_client.put(
        "/api/files/content",
        json={"path": "configs/settings.yaml", "content": "server:\n  name: Test\n"},
        headers=CSRF_HEADERS,
    ).status_code == 200
    assert auth_client.put(
        "/api/files/content",
        json={"path": "configs/settings.yaml", "content": "server: [unclosed\n"},
        headers=CSRF_HEADERS,
    ).status_code == 400

    # TOML valid / invalid
    assert auth_client.put(
        "/api/files/content",
        json={"path": "configs/custom.toml", "content": "[server]\nmax_players = 10\n"},
        headers=CSRF_HEADERS,
    ).status_code == 200
    assert auth_client.put(
        "/api/files/content",
        json={"path": "configs/custom.toml", "content": "[server\nmax_players = "},
        headers=CSRF_HEADERS,
    ).status_code == 400

    # .properties valid / invalid
    assert auth_client.put(
        "/api/files/content",
        json={"path": "configs/server.properties", "content": "# comment\nmax-players=16\n"},
        headers=CSRF_HEADERS,
    ).status_code == 200
    assert auth_client.put(
        "/api/files/content",
        json={"path": "configs/server.properties", "content": "not a valid line\n"},
        headers=CSRF_HEADERS,
    ).status_code == 400


@pytest.mark.parametrize(
    "bad_path",
    ["../etc/passwd", "/etc/passwd", ".hytale-control", ".hytale-control/settings.json"],
)
def test_file_manager_traversal_blocked(auth_client: TestClient, bad_path: str) -> None:
    assert auth_client.get("/api/files/browse", params={"path": bad_path}).status_code in (400, 404)
    assert auth_client.get("/api/files/download", params={"path": bad_path}).status_code in (400, 404)
    assert auth_client.delete("/api/files", params={"path": bad_path}, headers=CSRF_HEADERS).status_code in (400, 404)


def test_file_manager_blocks_logs_editing_and_symlinks(
    auth_client: TestClient, test_config: AppConfig
) -> None:
    # logs/panel.log is viewable read-only, not writable
    log_read = auth_client.get("/api/files/content", params={"path": "logs/panel.log"})
    assert log_read.status_code == 200
    assert log_read.json()["readonly"] is True
    assert auth_client.put(
        "/api/files/content",
        json={"path": "logs/panel.log", "content": "tamper"},
        headers=CSRF_HEADERS,
    ).status_code == 400

    # Symlink hidden from browse and blocked from download
    outside = test_config.server_data_dir.parent / "secret.txt"
    outside.write_text("hidden", encoding="utf-8")
    link = test_config.server_data_dir / "configs" / "link.txt"
    link.symlink_to(outside)

    entries = auth_client.get("/api/files/browse", params={"path": "configs"}).json()["entries"]
    assert all(e["name"] != "link.txt" for e in entries)
    assert auth_client.get("/api/files/download", params={"path": "configs/link.txt"}).status_code == 400


def test_yaml_alias_bomb_and_restricted_dirs(auth_client: TestClient) -> None:
    yaml_alias = "a: &a [\"lol\", \"lol\"]\nb: [*a, *a]\n"
    assert auth_client.put(
        "/api/files/content",
        json={"path": "configs/alias.yaml", "content": yaml_alias},
        headers=CSRF_HEADERS,
    ).status_code == 400

    # Uploads into logs/ and backups/ are rejected
    for restricted in ("logs", "backups"):
        resp = auth_client.post(
            "/api/files/upload",
            data={"path": restricted},
            files={"file": ("note.txt", b"hello", "text/plain")},
            headers=CSRF_HEADERS,
        )
        assert resp.status_code == 400

    # Deleting panel.log is rejected
    assert auth_client.delete(
        "/api/files",
        params={"path": "logs/panel.log"},
        headers=CSRF_HEADERS,
    ).status_code == 400
