"""Authentication, signed session cookies, rate limiting, and Origin/CSRF protection."""

from __future__ import annotations

import json
import math
import os
import secrets
import tempfile
import time
from collections import deque
from pathlib import Path
from typing import Mapping
from urllib.parse import urlparse

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import HTTPException, Request, Response, WebSocket, status
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

SESSION_COOKIE_NAME = "hc_session"
SESSION_SALT = "hytale-control-session"
CSRF_HEADER_NAME = "x-requested-with"
CSRF_HEADER_VALUE = "HytaleControl"
_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def get_client_ip(request: Request, trust_proxy: bool) -> str:
    """Resolve client IP, using the rightmost X-Forwarded-For hop only when TRUST_PROXY=true."""
    if trust_proxy:
        forwarded = request.headers.get("x-forwarded-for", "")
        if forwarded:
            parts = [item.strip() for item in forwarded.split(",") if item.strip()]
            if parts:
                return parts[-1]
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def verify_origin_header(headers: Mapping[str, str]) -> bool:
    """Ensure the Origin header, when supplied, matches the request Host header."""
    origin = headers.get("origin")
    if not origin:
        return True
    host = headers.get("host")
    if not host:
        return False
    parsed = urlparse(origin)
    if parsed.scheme not in ("http", "https"):
        return False
    return parsed.netloc.lower() == host.lower()


def verify_csrf_headers(request: Request) -> None:
    """Enforce same-origin checks and custom request header on state-changing requests."""
    if not verify_origin_header(request.headers):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Forbidden.")
    if request.headers.get(CSRF_HEADER_NAME) != CSRF_HEADER_VALUE:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Forbidden.")


class LoginRateLimiter:
    """Sliding-window per-IP rate limiter with global pruning and bounded memory."""

    def __init__(
        self,
        max_attempts: int = 5,
        window_seconds: int = 300,
        max_tracked_ips: int = 4096,
    ) -> None:
        self._max_attempts = max_attempts
        self._window_seconds = window_seconds
        self._max_tracked_ips = max_tracked_ips
        self._attempts: dict[str, deque[float]] = {}
        self._last_global_prune = time.monotonic()

    def _prune_ip(self, client_ip: str, now: float) -> deque[float]:
        bucket = self._attempts.get(client_ip)
        if bucket is None:
            return deque()
        cutoff = now - self._window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if not bucket:
            self._attempts.pop(client_ip, None)
        return bucket

    def _prune_global(self, now: float) -> None:
        if now - self._last_global_prune < 60 and len(self._attempts) < self._max_tracked_ips:
            return
        self._last_global_prune = now
        cutoff = now - self._window_seconds
        for ip in list(self._attempts.keys()):
            bucket = self._attempts[ip]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if not bucket:
                self._attempts.pop(ip, None)
        while len(self._attempts) >= self._max_tracked_ips:
            oldest_ip = next(iter(self._attempts))
            self._attempts.pop(oldest_ip, None)

    def check_allowed(self, client_ip: str) -> tuple[bool, int]:
        """Return ``(allowed, retry_after_seconds)``."""
        now = time.monotonic()
        self._prune_global(now)
        bucket = self._prune_ip(client_ip, now)
        if len(bucket) >= self._max_attempts:
            retry_after = max(1, math.ceil((bucket[0] + self._window_seconds) - now))
            return False, retry_after
        return True, 0

    def record_failure(self, client_ip: str) -> None:
        now = time.monotonic()
        self._prune_global(now)
        bucket = self._prune_ip(client_ip, now)
        bucket.append(now)
        self._attempts[client_ip] = bucket

    def record_success(self, client_ip: str) -> None:
        self._attempts.pop(client_ip, None)


class AuthManager:
    """Handles Argon2id password verification, signed cookies, and persistent session revocation."""

    def __init__(
        self,
        *,
        admin_password_hash: str,
        secret_key: str,
        session_ttl_seconds: int,
        cookie_secure: bool,
        trust_proxy: bool,
        revocation_file: Path | None = None,
    ) -> None:
        self._hasher = PasswordHasher()
        self._admin_password_hash = admin_password_hash
        self._serializer = URLSafeTimedSerializer(secret_key, salt=SESSION_SALT)
        self._session_ttl_seconds = session_ttl_seconds
        self._cookie_secure = cookie_secure
        self.trust_proxy = trust_proxy
        self._revocation_file = revocation_file
        self._revoked_sids: dict[str, float] = {}
        self.rate_limiter = LoginRateLimiter()
        self._load_revoked()

    def _load_revoked(self) -> None:
        if self._revocation_file is None or not self._revocation_file.exists():
            return
        if self._revocation_file.is_symlink() or self._revocation_file.parent.is_symlink():
            return
        try:
            data = json.loads(self._revocation_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if not isinstance(data, dict):
            return
        now = time.time()
        for sid, expiry in data.items():
            if isinstance(sid, str) and isinstance(expiry, (int, float)) and expiry > now:
                self._revoked_sids[sid] = float(expiry)

    def _persist_revoked(self) -> None:
        if self._revocation_file is None:
            return
        if self._revocation_file.parent.is_symlink() or self._revocation_file.is_symlink():
            return
        try:
            self._revocation_file.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(
                dir=self._revocation_file.parent, prefix=".revoked-", suffix=".tmp"
            )
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    json.dump(self._revoked_sids, handle)
                os.chmod(tmp_name, 0o600)
                os.replace(tmp_name, self._revocation_file)
            except Exception:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
        except OSError:
            pass

    def _prune_revoked(self) -> None:
        now = time.time()
        expired = [sid for sid, expiry in self._revoked_sids.items() if expiry <= now]
        for sid in expired:
            self._revoked_sids.pop(sid, None)

    def verify_password(self, plain_password: str) -> bool:
        """Verify plaintext password against the stored Argon2id hash."""
        if not isinstance(plain_password, str) or not plain_password:
            return False
        try:
            return bool(self._hasher.verify(self._admin_password_hash, plain_password))
        except (VerifyMismatchError, InvalidHashError, VerificationError):
            return False

    def create_session_token(self) -> str:
        """Issue a new signed session token with a unique revocation identifier."""
        payload = {"u": "admin", "sid": secrets.token_hex(16)}
        return self._serializer.dumps(payload)

    def verify_session_token(self, token: str | None) -> dict[str, str] | None:
        """Validate token signature, expiration, and revocation status."""
        if not token:
            return None
        self._prune_revoked()
        try:
            payload = self._serializer.loads(token, max_age=self._session_ttl_seconds)
        except (BadSignature, SignatureExpired):
            return None
        if not isinstance(payload, dict):
            return None
        sid = payload.get("sid")
        if payload.get("u") != "admin" or not isinstance(sid, str) or not sid:
            return None
        if sid in self._revoked_sids:
            return None
        return {"u": "admin", "sid": sid}

    def revoke_session_token(self, token: str | None) -> str | None:
        """Revoke a session token persistently until its natural TTL expires."""
        payload = self.verify_session_token(token)
        if payload is not None:
            sid = payload["sid"]
            self._revoked_sids[sid] = time.time() + self._session_ttl_seconds
            self._prune_revoked()
            self._persist_revoked()
            return sid
        return None

    def set_session_cookie(self, response: Response, token: str) -> None:
        """Attach the signed session token as an HttpOnly SameSite=Lax cookie."""
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=token,
            max_age=self._session_ttl_seconds,
            path="/",
            httponly=True,
            samesite="lax",
            secure=self._cookie_secure,
        )

    def clear_session_cookie(self, response: Response) -> None:
        """Remove the session cookie from the client."""
        response.delete_cookie(
            key=SESSION_COOKIE_NAME,
            path="/",
            httponly=True,
            samesite="lax",
            secure=self._cookie_secure,
        )


def require_auth(request: Request) -> dict[str, str]:
    """FastAPI dependency enforcing session authentication and CSRF checks."""
    auth_manager: AuthManager = request.app.state.auth_manager
    token = request.cookies.get(SESSION_COOKIE_NAME)
    session = auth_manager.verify_session_token(token)
    if session is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )
    if request.method in _MUTATING_METHODS:
        verify_csrf_headers(request)
    return session


def authenticate_websocket(websocket: WebSocket, auth_manager: AuthManager) -> dict[str, str] | None:
    """Validate Origin header and session cookie before accepting a WebSocket."""
    if not verify_origin_header(websocket.headers):
        return None
    token = websocket.cookies.get(SESSION_COOKIE_NAME)
    return auth_manager.verify_session_token(token)
