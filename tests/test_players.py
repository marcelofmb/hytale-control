"""Player management and live online player parsing tests."""

from __future__ import annotations

import time

import pytest
from fastapi.testclient import TestClient

from tests.conftest import CSRF_HEADERS


def _wait_for_online(client: TestClient, expected_name: str, present: bool = True, timeout: float = 5.0) -> list[dict]:
    deadline = time.monotonic() + timeout
    last: list[dict] = []
    while time.monotonic() < deadline:
        last = client.get("/api/players").json()["online"]
        found = any(p["name"].lower() == expected_name.lower() for p in last)
        if found == present:
            return last
        time.sleep(0.1)
    raise AssertionError(f"Expected {expected_name} present={present}, got {last}")


def test_player_lists_crud_offline_and_validation(auth_client: TestClient) -> None:
    initial = auth_client.get("/api/players").json()
    assert "Alex" in initial["whitelist"]["players"]
    assert initial["whitelist"]["enabled"] is False

    # Whitelist enable/add/remove
    assert auth_client.post("/api/players/action", json={"action": "whitelist_enable"}, headers=CSRF_HEADERS).json()["players"]["whitelist"]["enabled"] is True
    added = auth_client.post("/api/players/action", json={"action": "whitelist_add", "player": "Scout99"}, headers=CSRF_HEADERS).json()
    assert "Scout99" in added["players"]["whitelist"]["players"]
    removed = auth_client.post("/api/players/action", json={"action": "whitelist_remove", "player": "Scout99"}, headers=CSRF_HEADERS).json()
    assert "Scout99" not in removed["players"]["whitelist"]["players"]
    assert auth_client.post("/api/players/action", json={"action": "whitelist_disable"}, headers=CSRF_HEADERS).json()["players"]["whitelist"]["enabled"] is False

    # Op / De-op
    oped = auth_client.post("/api/players/action", json={"action": "op", "player": "Alex"}, headers=CSRF_HEADERS).json()
    assert "Alex" in oped["players"]["operators"]
    deoped = auth_client.post("/api/players/action", json={"action": "deop", "player": "Alex"}, headers=CSRF_HEADERS).json()
    assert "Alex" not in deoped["players"]["operators"]

    # Ban / Unban
    banned = auth_client.post(
        "/api/players/action",
        json={"action": "ban", "player": "Griefer1", "reason": "Spamming chat"},
        headers=CSRF_HEADERS,
    ).json()
    assert any(b["name"] == "Griefer1" and b["reason"] == "Spamming chat" for b in banned["players"]["banned"])
    unbanned = auth_client.post("/api/players/action", json={"action": "unban", "player": "Griefer1"}, headers=CSRF_HEADERS).json()
    assert all(b["name"] != "Griefer1" for b in unbanned["players"]["banned"])

    # Kick requires running server
    assert auth_client.post("/api/players/action", json={"action": "kick", "player": "Alex"}, headers=CSRF_HEADERS).status_code == 409


@pytest.mark.parametrize(
    "bad_player",
    ["", "a", "Alex; /stop", "Alex\n/stop", "../../etc", "bad name!", "-all", "foo..bar"],
)
def test_player_name_injection_rejected(auth_client: TestClient, bad_player: str) -> None:
    resp = auth_client.post(
        "/api/players/action",
        json={"action": "whitelist_add", "player": bad_player},
        headers=CSRF_HEADERS,
    )
    assert resp.status_code == 400


def test_player_reason_leading_dash_rejected(auth_client: TestClient) -> None:
    resp = auth_client.post(
        "/api/players/action",
        json={"action": "ban", "player": "Griefer1", "reason": "--silent"},
        headers=CSRF_HEADERS,
    )
    assert resp.status_code == 400


def test_live_online_players_parsed_and_kicked(auth_client: TestClient) -> None:
    assert auth_client.post("/api/server/start", headers=CSRF_HEADERS).status_code == 200
    _wait_for_online(auth_client, "Alex", present=True)
    _wait_for_online(auth_client, "Kweebec", present=True)

    kick_resp = auth_client.post(
        "/api/players/action",
        json={"action": "kick", "player": "Kweebec", "reason": "Testing"},
        headers=CSRF_HEADERS,
    )
    assert kick_resp.status_code == 200
    assert kick_resp.json()["command_sent"] == "/kick Kweebec Testing"
    _wait_for_online(auth_client, "Kweebec", present=False)

    assert auth_client.post("/api/server/stop", headers=CSRF_HEADERS).status_code == 200
    _wait_for_online(auth_client, "Alex", present=False)
