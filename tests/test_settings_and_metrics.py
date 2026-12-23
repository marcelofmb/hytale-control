"""Settings persistence and resource metrics tests."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.config import AppConfig
from tests.conftest import CSRF_HEADERS


def test_settings_update_persistence_and_reset(
    auth_client: TestClient, test_config: AppConfig
) -> None:
    initial = auth_client.get("/api/settings").json()
    assert initial["world_dir"] == "worlds"
    assert initial["memory_min"] == "4G"
    assert initial["memory_max"] == "4G"
    assert initial["game_port"] == 5520
    assert initial["has_overrides"] is False

    bad = auth_client.put(
        "/api/settings",
        json={"start_command": "sh -c 'whoami'"},
        headers=CSRF_HEADERS,
    )
    assert bad.status_code == 400

    bad_world = auth_client.put(
        "/api/settings",
        json={"world_dir": "plugins"},
        headers=CSRF_HEADERS,
    )
    assert bad_world.status_code == 400

    updated = auth_client.put(
        "/api/settings",
        json={
            "start_command": "java -Xms6G -Xmx6G -jar HytaleServer.jar --assets Assets.zip",
            "stop_command": "/stop",
            "world_dir": "worlds",
            "graceful_stop_timeout": 45,
        },
        headers=CSRF_HEADERS,
    )
    assert updated.status_code == 200
    data = updated.json()
    assert data["graceful_stop_timeout"] == 45
    assert data["has_overrides"] is True
    assert (test_config.server_data_dir / ".hytale-control" / "settings.json").is_file()

    reset_resp = auth_client.post("/api/settings/reset", headers=CSRF_HEADERS)
    assert reset_resp.status_code == 200
    assert reset_resp.json()["graceful_stop_timeout"] == test_config.default_graceful_stop_timeout
    assert reset_resp.json()["has_overrides"] is False


def test_metrics_endpoint_schema(auth_client: TestClient) -> None:
    resp = auth_client.get("/api/metrics")
    assert resp.status_code == 200
    data = resp.json()
    assert 0.0 <= data["cpu_percent"] <= 100.0 * 64
    assert data["memory_limit_mb"] > 0
    assert data["memory_used_mb"] >= 0
    assert 0.0 <= data["memory_percent"] <= 100.0
    assert data["uptime_seconds"] == 0
    assert data["disk_total_gb"] > 0
    assert data["status"] == "Stopped"
