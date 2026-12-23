"""Security boundary tests: command injection, path traversal, symlinks, headers."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import AppConfig
from app.security import (
    SecurityValidationError,
    sanitize_console_input,
    validate_backup_filename,
    validate_start_command,
)
from tests.conftest import CSRF_HEADERS


@pytest.mark.parametrize(
    "bad_cmd",
    [
        "",
        "java -jar HytaleServer.jar; id",
        "java -jar HytaleServer.jar | cat /etc/passwd",
        "java -jar HytaleServer.jar && whoami",
        "java -jar `id`.jar",
        "java -jar $(whoami).jar",
        "java -jar HytaleServer.jar > /tmp/out",
        "java -jar HytaleServer.jar\nid",
        "bash -c 'echo hi'",
        "/bin/sh -c id",
        "curl http://example.com/payload",
        "java -XX:OnError=id -jar HytaleServer.jar",
        "java -XX:OnOutOfMemoryError=id -jar HytaleServer.jar",
        "java -XX:Flags=/tmp/flags.txt -jar HytaleServer.jar",
        "java -XX:VMOptionsFile=/tmp/vm.options -jar HytaleServer.jar",
        "java @configs/jvm.options -jar HytaleServer.jar",
        "./bin/java -javaagent:/tmp/evil.jar -jar HytaleServer.jar",
        "./bin/java @args.txt -jar HytaleServer.jar",
        "java -javaagent:/tmp/evil.jar -jar HytaleServer.jar",
        "../outside.sh",
        "/usr/local/bin/other.sh",
    ],
)
def test_command_injection_and_disallowed_executables_rejected(
    tmp_path: Path, bad_cmd: str
) -> None:
    server_data = tmp_path / "server-data"
    server_data.mkdir()
    with pytest.raises(SecurityValidationError):
        validate_start_command(bad_cmd, server_data, {"java"})


def test_subprocess_env_excludes_panel_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, test_config: AppConfig
) -> None:
    from app.config import SettingsStore
    from app.server_manager import ServerManager

    monkeypatch.setenv("ADMIN_PASSWORD", "super-secret-pass-value")
    monkeypatch.setenv("SECRET_KEY", "super-secret-signing-key-value-32chars")
    monkeypatch.setenv("TS_AUTHKEY", "dummy-ts-auth-value")
    settings_store = SettingsStore(test_config)
    manager = ServerManager(test_config, settings_store)
    env = manager._build_subprocess_env()
    assert "ADMIN_PASSWORD" not in env
    assert "SECRET_KEY" not in env
    assert "TS_AUTHKEY" not in env
    assert env["GAME_PORT"] == str(test_config.game_port)


def test_symlink_script_escaping_server_data_rejected(tmp_path: Path) -> None:
    server_data = tmp_path / "server-data"
    server_data.mkdir()
    outside = tmp_path / "outside.sh"
    outside.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
    link = server_data / "start.sh"
    link.symlink_to(outside)

    with pytest.raises(SecurityValidationError):
        validate_start_command("./start.sh", server_data, {"java"})


def test_valid_start_commands_accepted(tmp_path: Path) -> None:
    server_data = tmp_path / "server-data"
    server_data.mkdir()
    argv = validate_start_command(
        "java -Xmx4G -jar HytaleServer.jar --assets Assets.zip",
        server_data,
        {"java"},
    )
    assert argv == ["java", "-Xmx4G", "-jar", "HytaleServer.jar", "--assets", "Assets.zip"]

    script = server_data / "start.sh"
    script.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    argv_script = validate_start_command("./start.sh --nogui", server_data, {"java"})
    assert argv_script[0] == str(script.resolve())
    assert argv_script[1:] == ["--nogui"]


@pytest.mark.parametrize(
    "bad_input",
    ["", "   ", "help\nstop", "help\rstop", "help\x00", "\x1b[31mhi", "a" * 513],
)
def test_console_input_sanitization(bad_input: str) -> None:
    with pytest.raises(SecurityValidationError):
        sanitize_console_input(bad_input)


@pytest.mark.parametrize(
    "bad_path",
    [
        "../etc/passwd",
        "universe/../../etc/passwd",
        "/etc/passwd",
        "..\\etc\\passwd",
        ".hytale-control/settings.json",
        "backups/world-backup-20260101-000000-abcd.zip",
        "secret.env",
        "start.sh",
    ],
)
def test_config_editor_blocks_path_traversal_and_disallowed_files(
    auth_client: TestClient, bad_path: str
) -> None:
    read_resp = auth_client.get("/api/files/content", params={"path": bad_path})
    assert read_resp.status_code in (400, 403, 404)

    write_resp = auth_client.put(
        "/api/files/content",
        json={"path": bad_path, "content": "{}"},
        headers=CSRF_HEADERS,
    )
    assert write_resp.status_code in (400, 403, 404)


def test_config_editor_blocks_symlink_escape(
    auth_client: TestClient, test_config: AppConfig
) -> None:
    outside_file = test_config.server_data_dir.parent / "secret.json"
    outside_file.write_text('{"secret": true}\n', encoding="utf-8")
    link = test_config.server_data_dir / "escape.json"
    link.symlink_to(outside_file)

    assert auth_client.get("/api/files/content", params={"path": "escape.json"}).status_code == 400
    assert (
        auth_client.put(
            "/api/files/content",
            json={"path": "escape.json", "content": "{}"},
            headers=CSRF_HEADERS,
        ).status_code
        == 400
    )
    listed = auth_client.get("/api/files").json()["files"]
    assert all(item["path"] != "escape.json" for item in listed)


@pytest.mark.parametrize(
    "bad_name",
    [
        "../config.json",
        "../../etc/passwd",
        "arbitrary.zip",
        "world-backup-20260101-000000-abcd.zip.bak",
    ],
)
def test_backup_filename_validation_blocks_traversal(
    auth_client: TestClient, bad_name: str
) -> None:
    with pytest.raises(SecurityValidationError):
        validate_backup_filename(bad_name)

    resp_dl = auth_client.get(f"/api/backups/{bad_name}/download")
    assert resp_dl.status_code in (400, 404)
    resp_del = auth_client.delete(f"/api/backups/{bad_name}", headers=CSRF_HEADERS)
    assert resp_del.status_code in (400, 404)


def test_security_headers_present(client: TestClient) -> None:
    page = client.get("/")
    assert page.status_code == 200
    assert "script-src 'self'" in page.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in page.headers["content-security-policy"]
    assert page.headers["x-content-type-options"] == "nosniff"
    assert page.headers["x-frame-options"] == "DENY"
    assert page.headers["referrer-policy"] == "no-referrer"

    api = client.get("/api/health")
    assert api.headers["cache-control"] == "no-store"
