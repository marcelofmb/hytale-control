"""Lifecycle and live WebSocket console tests using the built-in mock server."""

from __future__ import annotations

import time

from fastapi.testclient import TestClient

from tests.conftest import CSRF_HEADERS


def _wait_for_status(client: TestClient, target: str, timeout: float = 5.0) -> dict:
    deadline = time.monotonic() + timeout
    last = {}
    while time.monotonic() < deadline:
        last = client.get("/api/server/status").json()
        if last.get("status") == target:
            return last
        time.sleep(0.1)
    raise AssertionError(f"Expected status '{target}', got '{last}'")


def _collect_until(ws, needle: str, max_messages: int = 40) -> list[str]:
    seen: list[str] = []
    for _ in range(max_messages):
        msg = ws.receive_json()
        if msg.get("type") == "log":
            line = msg.get("line", "")
            seen.append(line)
            if needle in line:
                return seen
        elif msg.get("type") == "history":
            for item in msg.get("lines", []):
                line = item.get("line", "")
                seen.append(line)
                if needle in line:
                    return seen
    raise AssertionError(f"Did not observe '{needle}' in console logs: {seen[-10:]}")


def test_mock_server_start_console_commands_and_stop(auth_client: TestClient) -> None:
    start_resp = auth_client.post("/api/server/start", headers=CSRF_HEADERS)
    assert start_resp.status_code == 200
    first_pid = start_resp.json()["pid"]
    assert first_pid is not None

    # Starting while running returns 409.
    assert auth_client.post("/api/server/start", headers=CSRF_HEADERS).status_code == 409

    _wait_for_status(auth_client, "Running")

    with auth_client.websocket_connect("/ws/console") as ws:
        _collect_until(ws, "Server started!")
        ws.send_json({"type": "command", "command": "help"})
        _collect_until(ws, "Available mock commands:")
        ws.send_json({"type": "command", "command": "status"})
        _collect_until(ws, "State: Running (MOCK)")

    # Graceful stop.
    stop_resp = auth_client.post("/api/server/stop", headers=CSRF_HEADERS)
    assert stop_resp.status_code == 200
    assert _wait_for_status(auth_client, "Stopped")["pid"] is None

    # Restart spawns a fresh process.
    restart_resp = auth_client.post("/api/server/start", headers=CSRF_HEADERS)
    assert restart_resp.status_code == 200
    _wait_for_status(auth_client, "Running")
    restarted = auth_client.post("/api/server/restart", headers=CSRF_HEADERS)
    assert restarted.status_code == 200
    assert _wait_for_status(auth_client, "Running")["pid"] is not None

    # Force kill terminates cleanly.
    kill_resp = auth_client.post("/api/server/kill", headers=CSRF_HEADERS)
    assert kill_resp.status_code == 200
    assert _wait_for_status(auth_client, "Stopped")["pid"] is None
