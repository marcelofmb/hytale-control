"""Shared fixtures for Hytale Control tests."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

os.environ["HYTALE_CONTROL_TESTING"] = "1"

from app.config import AppConfig, build_default_start_command, ensure_server_layout, hash_admin_password  # noqa: E402
from app.main import create_app  # noqa: E402

TEST_PASSWORD = "TestAdminPass-9xK2!"
CSRF_HEADERS = {"X-Requested-With": "HytaleControl"}


@pytest.fixture()
def test_config(tmp_path: Path) -> AppConfig:
    server_data = tmp_path / "server-data"
    ensure_server_layout(server_data)
    return AppConfig(
        server_data_dir=server_data.resolve(),
        admin_password_hash=hash_admin_password(TEST_PASSWORD),
        secret_key="test-secret-key-with-sufficient-entropy-for-signing",
        ephemeral_secret_key=False,
        mock_server=True,
        default_start_command=build_default_start_command("4G", "4G", 5520),
        default_stop_command="/stop",
        default_world_dir="worlds",
        default_graceful_stop_timeout=10,
        allowed_executables=frozenset({"java"}),
        auto_start_server=False,
        cookie_secure=False,
        session_ttl_seconds=3600,
        trust_proxy=False,
        memory_min="4G",
        memory_max="4G",
        game_port=5520,
        tailscale_socket=str(tmp_path / "tailscaled.sock"),
        ts_hostname="hytale-server",
    )


@pytest.fixture()
def client(test_config: AppConfig):
    app = create_app(test_config)
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def auth_client(client: TestClient) -> TestClient:
    resp = client.post(
        "/api/auth/login",
        json={"password": TEST_PASSWORD},
        headers=CSRF_HEADERS,
    )
    assert resp.status_code == 200
    return client
