"""Authentication, CSRF, Origin, rate limiting, and WebSocket auth tests."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.auth import SESSION_COOKIE_NAME
from app.config import hash_admin_password
from tests.conftest import CSRF_HEADERS, TEST_PASSWORD


@pytest.mark.parametrize(
    "bad_password",
    ["", "change-me-in-env", "change-me", "password", "admin", "short", "12345678"],
)
def test_rejects_weak_or_placeholder_passwords(bad_password: str) -> None:
    with pytest.raises(RuntimeError):
        hash_admin_password(bad_password)


def test_public_endpoints_do_not_leak_state(client: TestClient) -> None:
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json() == {"status": "ok"}

    status_resp = client.get("/api/auth/status")
    assert status_resp.status_code == 200
    assert status_resp.json() == {"authenticated": False}


@pytest.mark.parametrize(
    "method,path,body",
    [
        ("GET", "/api/server/status", None),
        ("POST", "/api/server/start", None),
        ("POST", "/api/server/stop", None),
        ("POST", "/api/server/kill", None),
        ("POST", "/api/server/restart", None),
        ("POST", "/api/server/command", {"command": "help"}),
        ("GET", "/api/metrics", None),
        ("GET", "/api/players", None),
        ("POST", "/api/players/action", {"action": "whitelist_enable"}),
        ("GET", "/api/files", None),
        ("GET", "/api/files/browse?path=", None),
        ("POST", "/api/files/folder", {"parent": "", "name": "tmp"}),
        ("GET", "/api/files/download?path=configs/config.json", None),
        ("DELETE", "/api/files?path=configs/config.json", None),
        ("GET", "/api/files/content?path=configs/config.json", None),
        ("PUT", "/api/files/content", {"path": "configs/config.json", "content": "{}"}),
        ("GET", "/api/backups", None),
        ("POST", "/api/backups", None),
        ("GET", "/api/backups/world-backup-20260101-000000-abcd.zip/download", None),
        ("DELETE", "/api/backups/world-backup-20260101-000000-abcd.zip", None),
        ("GET", "/api/plugins", None),
        ("POST", "/api/plugins/sample.jar/toggle", {"enabled": False}),
        ("DELETE", "/api/plugins/sample.jar", None),
        ("GET", "/api/network/tailscale", None),
        ("GET", "/api/settings", None),
        ("PUT", "/api/settings", {"world_dir": "worlds"}),
        ("POST", "/api/settings/reset", None),
        ("POST", "/api/auth/logout", None),
    ],
)
def test_all_protected_endpoints_require_auth(
    client: TestClient, method: str, path: str, body: dict | None
) -> None:
    kwargs = {"headers": CSRF_HEADERS}
    if body is not None:
        kwargs["json"] = body
    resp = client.request(method, path, **kwargs)
    assert resp.status_code == 401


def test_upload_endpoints_require_auth(client: TestClient) -> None:
    resp_file = client.post(
        "/api/files/upload",
        data={"path": "configs"},
        files={"file": ("note.txt", b"hello", "text/plain")},
        headers=CSRF_HEADERS,
    )
    assert resp_file.status_code == 401

    resp_plugin = client.post(
        "/api/plugins/upload",
        files={"file": ("mod.jar", b"jar", "application/java-archive")},
        headers=CSRF_HEADERS,
    )
    assert resp_plugin.status_code == 401


def test_websocket_rejects_unauthenticated(client: TestClient) -> None:
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect("/ws/console"):
            pass
    assert exc_info.value.code == 1008


def test_websocket_rejects_mismatched_origin(auth_client: TestClient) -> None:
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with auth_client.websocket_connect(
            "/ws/console", headers={"origin": "https://evil.example"}
        ):
            pass
    assert exc_info.value.code == 1008


def test_login_cookie_flags_csrf_and_logout_revocation(client: TestClient) -> None:
    missing_csrf = client.post("/api/auth/login", json={"password": TEST_PASSWORD})
    assert missing_csrf.status_code == 403

    bad_origin = client.post(
        "/api/auth/login",
        json={"password": TEST_PASSWORD},
        headers={**CSRF_HEADERS, "Origin": "https://evil.example"},
    )
    assert bad_origin.status_code == 403

    login_resp = client.post(
        "/api/auth/login",
        json={"password": TEST_PASSWORD},
        headers=CSRF_HEADERS,
    )
    assert login_resp.status_code == 200
    set_cookie = login_resp.headers.get("set-cookie", "").lower()
    assert f"{SESSION_COOKIE_NAME}=" in set_cookie
    assert "httponly" in set_cookie
    assert "samesite=lax" in set_cookie

    saved_cookie = client.cookies.get(SESSION_COOKIE_NAME)
    assert saved_cookie

    assert client.post("/api/server/start").status_code == 403

    assert client.post("/api/auth/logout", headers=CSRF_HEADERS).status_code == 200
    client.cookies.set(SESSION_COOKIE_NAME, saved_cookie)
    assert client.get("/api/server/status").status_code == 401


def test_login_rate_limiting(client: TestClient) -> None:
    for _ in range(5):
        resp = client.post(
            "/api/auth/login",
            json={"password": "wrong-password-attempt"},
            headers=CSRF_HEADERS,
        )
        assert resp.status_code == 401
        assert resp.json()["detail"] == "Invalid credentials."

    blocked = client.post(
        "/api/auth/login",
        json={"password": TEST_PASSWORD},
        headers=CSRF_HEADERS,
    )
    assert blocked.status_code == 429
    assert int(blocked.headers["retry-after"]) >= 1


def test_persistent_session_revocation_and_body_size_guard(
    tmp_path, auth_client: TestClient
) -> None:
    from app.auth import AuthManager

    revocation_file = tmp_path / "revoked_sessions.json"
    pw_hash = hash_admin_password(TEST_PASSWORD)
    secret = "test-secret-key-with-sufficient-entropy-for-signing"
    mgr1 = AuthManager(
        admin_password_hash=pw_hash,
        secret_key=secret,
        session_ttl_seconds=3600,
        cookie_secure=False,
        trust_proxy=False,
        revocation_file=revocation_file,
    )
    token = mgr1.create_session_token()
    assert mgr1.verify_session_token(token) is not None
    assert mgr1.revoke_session_token(token) is not None
    assert revocation_file.exists()
    assert (revocation_file.stat().st_mode & 0o777) == 0o600

    mgr2 = AuthManager(
        admin_password_hash=pw_hash,
        secret_key=secret,
        session_ttl_seconds=3600,
        cookie_secure=False,
        trust_proxy=False,
        revocation_file=revocation_file,
    )
    assert mgr2.verify_session_token(token) is None

    oversized = auth_client.put(
        "/api/files/content",
        content=b"{}",
        headers={
            **CSRF_HEADERS,
            "Content-Type": "application/json",
            "Content-Length": str(3 * 1024 * 1024),
        },
    )
    assert oversized.status_code == 413
