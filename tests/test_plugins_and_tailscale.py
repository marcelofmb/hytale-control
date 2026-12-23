"""Plugins management and Tailscale LocalAPI status tests."""

from __future__ import annotations

import json
import socket
import threading
from pathlib import Path

from fastapi.testclient import TestClient

from app.config import AppConfig
from app.tailscale_manager import TailscaleManager
from tests.conftest import CSRF_HEADERS


def test_plugins_list_upload_toggle_delete(auth_client: TestClient) -> None:
    listed = auth_client.get("/api/plugins").json()["plugins"]
    names = {p["filename"] for p in listed}
    assert "hytale-essentials-1.0.0.jar" in names
    assert "world-guard-0.9.jar.disabled" in names

    # Reject non-plugin extension
    bad_up = auth_client.post(
        "/api/plugins/upload",
        files={"file": ("malware.sh", b"echo hi", "application/x-sh")},
        headers=CSRF_HEADERS,
    )
    assert bad_up.status_code == 400

    # Upload valid jar
    up = auth_client.post(
        "/api/plugins/upload",
        files={"file": ("custom-mod-1.0.jar", b"JARBYTES", "application/java-archive")},
        headers=CSRF_HEADERS,
    )
    assert up.status_code == 201
    assert up.json()["enabled"] is True

    # Disable then re-enable
    dis = auth_client.post(
        "/api/plugins/custom-mod-1.0.jar/toggle",
        json={"enabled": False},
        headers=CSRF_HEADERS,
    )
    assert dis.status_code == 200
    assert dis.json()["filename"] == "custom-mod-1.0.jar.disabled"
    assert dis.json()["enabled"] is False

    en = auth_client.post(
        "/api/plugins/custom-mod-1.0.jar.disabled/toggle",
        json={"enabled": True},
        headers=CSRF_HEADERS,
    )
    assert en.status_code == 200
    assert en.json()["filename"] == "custom-mod-1.0.jar"
    assert en.json()["enabled"] is True

    # Delete plugin
    assert auth_client.delete("/api/plugins/custom-mod-1.0.jar", headers=CSRF_HEADERS).status_code == 200
    after = auth_client.get("/api/plugins").json()["plugins"]
    assert all(p["name"] != "custom-mod-1.0.jar" for p in after)


def test_tailscale_status_missing_socket_returns_graceful_fallback(auth_client: TestClient) -> None:
    resp = auth_client.get("/api/network/tailscale")
    assert resp.status_code == 200
    data = resp.json()
    assert data["connected"] is False
    assert data["socket_available"] is False
    assert data["backend_state"] == "NotDetected"
    assert "udp:5520" in data["acl_template"]
    assert "autogroup:shared" in data["acl_template"]


def test_tailscale_localapi_unix_socket_parsing(tmp_path: Path) -> None:
    sock_path = tmp_path / "tailscaled.sock"
    sample_status = {
        "BackendState": "Running",
        "Version": "1.99.0",
        "CurrentTailnet": {"Name": "example-tailnet"},
        "Self": {
            "HostName": "hytale-server",
            "DNSName": "hytale-server.example.ts.net.",
            "TailscaleIPs": ["192.0.2.10"],
            "Relay": "fra",
        },
        "Peer": {
            "peer1": {
                "HostName": "friend-pc",
                "OS": "windows",
                "Online": True,
                "Relay": "fra",
                "ShareeNode": True,
            },
            "peer2": {
                "HostName": "laptop",
                "OS": "linux",
                "Online": False,
                "Relay": "ams",
                "ShareeNode": False,
            },
        },
    }
    payload = json.dumps(sample_status).encode("utf-8")
    http_response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n"
        + f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode("ascii")
        + payload
    )

    server_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server_sock.bind(str(sock_path))
    server_sock.listen(1)

    def serve_once() -> None:
        conn, _ = server_sock.accept()
        try:
            conn.recv(1024)
            conn.sendall(http_response)
        finally:
            conn.close()
            server_sock.close()

    thread = threading.Thread(target=serve_once, daemon=True)
    thread.start()

    manager = TailscaleManager(str(sock_path), "hytale-server", 5520)
    result = manager._fetch_status_sync()
    thread.join(timeout=2.0)

    assert result["connected"] is True
    assert result["socket_available"] is True
    assert result["dns_name"] == "hytale-server.example.ts.net"
    assert result["online_peers"] == 1
    assert result["total_peers"] == 2
    assert result["peers"][0]["hostname"] == "friend-pc"
    assert result["peers"][0]["shared"] is True


def test_tailscale_existing_unreadable_socket_marks_available(tmp_path: Path) -> None:
    fake_sock = tmp_path / "tailscaled.sock"
    fake_sock.write_text("", encoding="utf-8")
    manager = TailscaleManager(str(fake_sock), "hytale-server", 5520)
    result = manager._fetch_status_sync()
    assert result["socket_available"] is True
    assert result["connected"] is False
