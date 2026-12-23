"""FastAPI entrypoint for Hytale Control."""

from __future__ import annotations

import asyncio
import json
import logging
import os
from contextlib import asynccontextmanager
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any

from fastapi import (
    Depends,
    FastAPI,
    File,
    Form,
    HTTPException,
    Query,
    Request,
    Response,
    UploadFile,
    WebSocket,
    WebSocketDisconnect,
    status,
)
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.auth import (
    SESSION_COOKIE_NAME,
    AuthManager,
    authenticate_websocket,
    get_client_ip,
    require_auth,
    verify_csrf_headers,
)
from app.backup_manager import BackupConflictError, BackupManager
from app.config import AppConfig, SettingsStore, load_config
from app.file_manager import FileManager
from app.metrics import MetricsCollector
from app.player_manager import PlayerManager
from app.plugin_manager import PluginManager
from app.security import INTERNAL_DIR_NAME, SecurityValidationError
from app.server_manager import ServerConflictError, ServerManager
from app.tailscale_manager import TailscaleManager

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"

_MAX_UPLOAD_BODY_BYTES = 105 * 1024 * 1024  # 105 MiB (100 MiB file + multipart overhead)
_MAX_JSON_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB for API JSON bodies
_UPLOAD_PATHS = frozenset({"/api/files/upload", "/api/plugins/upload"})
_PRE_AUTH_BODY_PATHS = frozenset({"/api/files/upload", "/api/plugins/upload", "/api/files/content"})

_CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)


class LoginRequest(BaseModel):
    password: str = Field(..., min_length=1, max_length=256)


class ConsoleCommandRequest(BaseModel):
    command: str = Field(..., min_length=1, max_length=512)


class FileWriteRequest(BaseModel):
    path: str = Field(..., min_length=1, max_length=512)
    content: str = Field(..., max_length=1_200_000)


class FolderCreateRequest(BaseModel):
    parent: str = Field(default="", max_length=512)
    name: str = Field(..., min_length=1, max_length=100)


class PlayerActionRequest(BaseModel):
    action: str = Field(..., min_length=1, max_length=32)
    player: str | None = Field(default=None, max_length=64)
    reason: str | None = Field(default=None, max_length=120)


class PluginToggleRequest(BaseModel):
    enabled: bool


class SettingsUpdateRequest(BaseModel):
    start_command: str | None = Field(default=None, max_length=1024)
    stop_command: str | None = Field(default=None, max_length=128)
    world_dir: str | None = Field(default=None, max_length=256)
    graceful_stop_timeout: int | None = Field(default=None, ge=5, le=120)


class _BodyGuardMiddleware:
    """ASGI guard enforcing pre-parsing auth on upload/write routes and Content-Length limits."""

    def __init__(self, app, auth_manager: AuthManager) -> None:
        self.app = app
        self.auth_manager = auth_manager

    async def _send_json(self, send, status_code: int, detail: str) -> None:
        body = json.dumps({"detail": detail}).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": status_code,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                    (b"cache-control", b"no-store"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        method = scope.get("method", "GET").upper()
        headers = {k.decode("latin1").lower(): v.decode("latin1") for k, v in scope.get("headers", [])}

        # Check auth BEFORE FastAPI reads/spools multipart upload or large JSON bodies.
        if path in _PRE_AUTH_BODY_PATHS and method in ("POST", "PUT"):
            cookie = SimpleCookie()
            raw_cookie = headers.get("cookie", "")
            if raw_cookie:
                cookie.load(raw_cookie)
            morsel = cookie.get(SESSION_COOKIE_NAME)
            token = morsel.value if morsel else None
            if self.auth_manager.verify_session_token(token) is None:
                await self._send_json(send, 401, "Authentication required.")
                return

        if path.startswith("/api/") and method in ("POST", "PUT", "PATCH"):
            max_bytes = _MAX_UPLOAD_BODY_BYTES if path in _UPLOAD_PATHS else _MAX_JSON_BODY_BYTES
            content_length = headers.get("content-length")
            if content_length is not None:
                try:
                    length = int(content_length)
                except ValueError:
                    await self._send_json(send, 400, "Invalid Content-Length header.")
                    return
                if length > max_bytes:
                    await self._send_json(send, 413, "Request payload is too large.")
                    return

        await self.app(scope, receive, send)


def create_app(config: AppConfig | None = None) -> FastAPI:
    """Create and configure a FastAPI instance."""
    app_config = config if config is not None else load_config()
    settings_store = SettingsStore(app_config)
    revocation_file = app_config.server_data_dir / INTERNAL_DIR_NAME / "revoked_sessions.json"
    auth_manager = AuthManager(
        admin_password_hash=app_config.admin_password_hash,
        secret_key=app_config.secret_key,
        session_ttl_seconds=app_config.session_ttl_seconds,
        cookie_secure=app_config.cookie_secure,
        trust_proxy=app_config.trust_proxy,
        revocation_file=revocation_file,
    )
    player_manager = PlayerManager(app_config.server_data_dir)
    server_manager = ServerManager(app_config, settings_store, player_manager=player_manager)
    metrics_collector = MetricsCollector(app_config.server_data_dir)
    file_manager = FileManager(app_config.server_data_dir)
    backup_manager = BackupManager(app_config.server_data_dir)
    plugin_manager = PluginManager(app_config.server_data_dir)
    tailscale_manager = TailscaleManager(
        socket_path=app_config.tailscale_socket,
        hostname=app_config.ts_hostname,
        game_port=app_config.game_port,
    )
    active_ws: dict[str, set[WebSocket]] = {}

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        server_manager.seed_mock_data_if_needed()
        if app_config.auto_start_server:
            try:
                await server_manager.start()
            except Exception as exc:
                logger.error("Auto-start failed: %s", exc)
        yield
        for sockets in list(active_ws.values()):
            for ws in list(sockets):
                try:
                    await ws.close(code=1001)
                except Exception:
                    pass
        await server_manager.shutdown()

    app = FastAPI(
        title="Hytale Control",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.config = app_config
    app.state.settings_store = settings_store
    app.state.auth_manager = auth_manager
    app.state.player_manager = player_manager
    app.state.server_manager = server_manager
    app.state.metrics_collector = metrics_collector
    app.state.file_manager = file_manager
    app.state.backup_manager = backup_manager
    app.state.plugin_manager = plugin_manager
    app.state.tailscale_manager = tailscale_manager

    app.add_middleware(_BodyGuardMiddleware, auth_manager=auth_manager)

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = _CSP_POLICY
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if app_config.cookie_secure:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    async def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/api/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/auth/status")
    async def auth_status(request: Request) -> dict[str, Any]:
        token = request.cookies.get(SESSION_COOKIE_NAME)
        authenticated = auth_manager.verify_session_token(token) is not None
        if not authenticated:
            return {"authenticated": False}
        return {"authenticated": True, "mock_mode": app_config.mock_server}

    @app.post("/api/auth/login")
    async def login(payload: LoginRequest, request: Request, response: Response) -> dict[str, Any]:
        verify_csrf_headers(request)
        client_ip = get_client_ip(request, auth_manager.trust_proxy)
        allowed, retry_after = auth_manager.rate_limiter.check_allowed(client_ip)
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many failed login attempts. Please try again later.",
                headers={"Retry-After": str(retry_after)},
            )

        # Offload CPU/memory-hard Argon2id verification off the event loop.
        password_ok = await asyncio.to_thread(auth_manager.verify_password, payload.password)
        if not password_ok:
            auth_manager.rate_limiter.record_failure(client_ip)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid credentials.",
            )

        auth_manager.rate_limiter.record_success(client_ip)
        token = auth_manager.create_session_token()
        auth_manager.set_session_cookie(response, token)
        return {"authenticated": True, "mock_mode": app_config.mock_server}

    @app.post("/api/auth/logout")
    async def logout(
        request: Request,
        response: Response,
        _session: dict[str, str] = Depends(require_auth),
    ) -> dict[str, bool]:
        token = request.cookies.get(SESSION_COOKIE_NAME)
        sid = auth_manager.revoke_session_token(token)
        if sid and sid in active_ws:
            for ws in list(active_ws.pop(sid, set())):
                try:
                    await ws.close(code=1008)
                except Exception:
                    pass
        auth_manager.clear_session_cookie(response)
        return {"ok": True}

    # --- Server Lifecycle & Console ---
    @app.get("/api/server/status")
    async def server_status(_session: dict[str, str] = Depends(require_auth)) -> dict[str, Any]:
        return server_manager.get_state()

    @app.post("/api/server/start")
    async def server_start(_session: dict[str, str] = Depends(require_auth)) -> dict[str, Any]:
        try:
            return await server_manager.start()
        except ServerConflictError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
        except (SecurityValidationError, ValueError) as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    @app.post("/api/server/stop")
    async def server_stop(_session: dict[str, str] = Depends(require_auth)) -> dict[str, Any]:
        return await server_manager.stop()

    @app.post("/api/server/kill")
    async def server_kill(_session: dict[str, str] = Depends(require_auth)) -> dict[str, Any]:
        return await server_manager.force_kill()

    @app.post("/api/server/restart")
    async def server_restart(_session: dict[str, str] = Depends(require_auth)) -> dict[str, Any]:
        try:
            return await server_manager.restart()
        except ServerConflictError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
        except (SecurityValidationError, ValueError) as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    @app.post("/api/server/command")
    async def server_command(
        payload: ConsoleCommandRequest,
        _session: dict[str, str] = Depends(require_auth),
    ) -> dict[str, Any]:
        try:
            sent = await server_manager.send_command(payload.command)
        except SecurityValidationError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except ServerConflictError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
        return {"ok": True, "command": sent}

    @app.get("/api/metrics")
    async def metrics(_session: dict[str, str] = Depends(require_auth)) -> dict[str, Any]:
        return await asyncio.to_thread(metrics_collector.collect, server_manager)

    # --- Player Management ---
    @app.get("/api/players")
    async def get_players(_session: dict[str, str] = Depends(require_auth)) -> dict[str, Any]:
        return await asyncio.to_thread(player_manager.get_snapshot)

    @app.post("/api/players/action")
    async def player_action(
        payload: PlayerActionRequest,
        _session: dict[str, str] = Depends(require_auth),
    ) -> dict[str, Any]:
        try:
            return await player_manager.apply_action(
                action=payload.action,
                player=payload.player,
                reason=payload.reason,
                server_manager=server_manager,
            )
        except (SecurityValidationError, ValueError) as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except ServerConflictError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    # --- Organized File Manager & Config Editor ---
    @app.get("/api/files/browse")
    async def browse_files(
        path: str = Query(default="", max_length=512),
        _session: dict[str, str] = Depends(require_auth),
    ) -> dict[str, Any]:
        try:
            return await asyncio.to_thread(file_manager.browse, path)
        except (SecurityValidationError, NotADirectoryError) as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Directory not found.") from exc

    @app.post("/api/files/folder", status_code=status.HTTP_201_CREATED)
    async def create_folder(
        payload: FolderCreateRequest,
        _session: dict[str, str] = Depends(require_auth),
    ) -> dict[str, Any]:
        try:
            return await asyncio.to_thread(file_manager.create_folder, payload.parent, payload.name)
        except (SecurityValidationError, NotADirectoryError) as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Parent directory not found.") from exc
        except FileExistsError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    @app.post("/api/files/upload", status_code=status.HTTP_201_CREATED)
    async def upload_file(
        path: str = Form(default="", max_length=512),
        file: UploadFile = File(...),
        _session: dict[str, str] = Depends(require_auth),
    ) -> dict[str, Any]:
        try:
            return await file_manager.save_upload(path, file.filename or "", file)
        except (SecurityValidationError, ValueError, NotADirectoryError) as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Destination folder not found.") from exc

    @app.get("/api/files/download")
    async def download_file(
        path: str = Query(..., min_length=1, max_length=512),
        _session: dict[str, str] = Depends(require_auth),
    ) -> FileResponse:
        try:
            target = file_manager.get_download_path(path)
        except SecurityValidationError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found.") from exc
        return FileResponse(
            path=target,
            media_type="application/octet-stream",
            filename=target.name,
            headers={"X-Content-Type-Options": "nosniff"},
        )

    @app.delete("/api/files")
    async def delete_file(
        path: str = Query(..., min_length=1, max_length=512),
        _session: dict[str, str] = Depends(require_auth),
    ) -> dict[str, bool]:
        try:
            await asyncio.to_thread(file_manager.delete_entry, path)
        except (SecurityValidationError, ValueError) as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Entry not found.") from exc
        return {"ok": True}

    @app.get("/api/files")
    async def list_files(_session: dict[str, str] = Depends(require_auth)) -> dict[str, Any]:
        files = await asyncio.to_thread(file_manager.list_files)
        return {"files": files}

    @app.get("/api/files/content")
    async def read_file(
        path: str = Query(..., min_length=1, max_length=512),
        _session: dict[str, str] = Depends(require_auth),
    ) -> dict[str, Any]:
        try:
            return await asyncio.to_thread(file_manager.read_file, path)
        except (SecurityValidationError, ValueError) as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found.") from exc

    @app.put("/api/files/content")
    async def write_file(
        payload: FileWriteRequest,
        _session: dict[str, str] = Depends(require_auth),
    ) -> dict[str, Any]:
        try:
            return await asyncio.to_thread(file_manager.write_file, payload.path, payload.content)
        except (SecurityValidationError, ValueError) as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    # --- Backups ---
    @app.get("/api/backups")
    async def list_backups(_session: dict[str, str] = Depends(require_auth)) -> dict[str, Any]:
        effective = settings_store.get_effective()
        backups = await asyncio.to_thread(backup_manager.list_backups)
        return {"world_dir": effective["world_dir"], "backups": backups}

    @app.post("/api/backups", status_code=status.HTTP_201_CREATED)
    async def create_backup(_session: dict[str, str] = Depends(require_auth)) -> dict[str, Any]:
        effective = settings_store.get_effective()
        try:
            return await backup_manager.create_backup(effective["world_dir"])
        except BackupConflictError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
        except (SecurityValidationError, NotADirectoryError) as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Configured world directory does not exist.",
            ) from exc

    @app.get("/api/backups/{filename}/download")
    async def download_backup(
        filename: str,
        _session: dict[str, str] = Depends(require_auth),
    ) -> FileResponse:
        try:
            target = backup_manager.get_backup_path(filename)
        except SecurityValidationError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Backup not found.") from exc
        return FileResponse(
            path=target,
            media_type="application/zip",
            filename=target.name,
            headers={"X-Content-Type-Options": "nosniff"},
        )

    @app.delete("/api/backups/{filename}")
    async def delete_backup(
        filename: str,
        _session: dict[str, str] = Depends(require_auth),
    ) -> dict[str, bool]:
        try:
            await asyncio.to_thread(backup_manager.delete_backup, filename)
        except SecurityValidationError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Backup not found.") from exc
        return {"ok": True}

    # --- Plugins & Tailscale Networking ---
    @app.get("/api/plugins")
    async def list_plugins(_session: dict[str, str] = Depends(require_auth)) -> dict[str, Any]:
        plugins = await asyncio.to_thread(plugin_manager.list_plugins)
        return {"plugins": plugins}

    @app.post("/api/plugins/{filename}/toggle")
    async def toggle_plugin(
        filename: str,
        payload: PluginToggleRequest,
        _session: dict[str, str] = Depends(require_auth),
    ) -> dict[str, Any]:
        try:
            return await asyncio.to_thread(plugin_manager.toggle_plugin, filename, payload.enabled)
        except SecurityValidationError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Plugin not found.") from exc
        except FileExistsError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    @app.post("/api/plugins/upload", status_code=status.HTTP_201_CREATED)
    async def upload_plugin(
        file: UploadFile = File(...),
        _session: dict[str, str] = Depends(require_auth),
    ) -> dict[str, Any]:
        try:
            return await plugin_manager.upload_plugin(file.filename or "", file)
        except (SecurityValidationError, ValueError) as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    @app.delete("/api/plugins/{filename}")
    async def delete_plugin(
        filename: str,
        _session: dict[str, str] = Depends(require_auth),
    ) -> dict[str, bool]:
        try:
            await asyncio.to_thread(plugin_manager.delete_plugin, filename)
        except SecurityValidationError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Plugin not found.") from exc
        return {"ok": True}

    @app.get("/api/network/tailscale")
    async def tailscale_status(_session: dict[str, str] = Depends(require_auth)) -> dict[str, Any]:
        return await tailscale_manager.get_status()

    # --- Settings ---
    @app.get("/api/settings")
    async def get_settings(_session: dict[str, str] = Depends(require_auth)) -> dict[str, Any]:
        return await asyncio.to_thread(settings_store.get_effective)

    @app.put("/api/settings")
    async def update_settings(
        payload: SettingsUpdateRequest,
        _session: dict[str, str] = Depends(require_auth),
    ) -> dict[str, Any]:
        updates = {k: v for k, v in payload.model_dump().items() if v is not None}
        try:
            return await asyncio.to_thread(settings_store.update, updates)
        except SecurityValidationError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    @app.post("/api/settings/reset")
    async def reset_settings(_session: dict[str, str] = Depends(require_auth)) -> dict[str, Any]:
        return await asyncio.to_thread(settings_store.reset)

    # --- WebSocket Console ---
    @app.websocket("/ws/console")
    async def console_ws(websocket: WebSocket) -> None:
        session = authenticate_websocket(websocket, auth_manager)
        if session is None:
            await websocket.close(code=1008)
            return

        sid = session["sid"]
        token = websocket.cookies.get(SESSION_COOKIE_NAME)
        await websocket.accept()
        try:
            queue = server_manager.subscribe()
        except ServerConflictError:
            await websocket.close(code=1013)
            return

        active_ws.setdefault(sid, set()).add(websocket)

        async def sender_loop() -> None:
            history = server_manager.get_log_history()
            await websocket.send_json({"type": "status", **server_manager.get_state()})
            await websocket.send_json({"type": "players", "online": player_manager.get_online()})
            await websocket.send_json({"type": "history", "lines": history})
            while True:
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=30.0)
                except asyncio.TimeoutError:
                    # Periodically re-verify session validity / expiry.
                    if auth_manager.verify_session_token(token) is None:
                        await websocket.close(code=1008)
                        return
                    continue
                await websocket.send_json(event)

        async def receiver_loop() -> None:
            while True:
                raw_text = await websocket.receive_text()
                if auth_manager.verify_session_token(token) is None:
                    await websocket.close(code=1008)
                    return
                try:
                    data = json.loads(raw_text)
                except json.JSONDecodeError:
                    await websocket.send_json(
                        {"type": "error", "message": "Invalid WebSocket message format."}
                    )
                    continue
                if not isinstance(data, dict):
                    continue
                msg_type = data.get("type")
                if msg_type == "ping":
                    await websocket.send_json({"type": "pong"})
                elif msg_type == "command":
                    cmd = data.get("command", "")
                    try:
                        await server_manager.send_command(cmd)
                    except (SecurityValidationError, ServerConflictError) as exc:
                        await websocket.send_json({"type": "error", "message": str(exc)})

        sender = asyncio.create_task(sender_loop())
        receiver = asyncio.create_task(receiver_loop())
        try:
            done, pending = await asyncio.wait(
                [sender, receiver], return_when=asyncio.FIRST_COMPLETED
            )
            for task in pending:
                task.cancel()
            for task in done:
                exc = task.exception()
                if exc is not None and not isinstance(exc, WebSocketDisconnect):
                    logger.debug("WebSocket task closed with exception: %s", exc)
        except WebSocketDisconnect:
            pass
        finally:
            for task in (sender, receiver):
                if not task.done():
                    task.cancel()
            await asyncio.gather(sender, receiver, return_exceptions=True)
            server_manager.unsubscribe(queue)
            bucket = active_ws.get(sid)
            if bucket is not None:
                bucket.discard(websocket)
                if not bucket:
                    active_ws.pop(sid, None)

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(_request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled error: %s", exc)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal server error."},
        )

    return app


if os.environ.get("HYTALE_CONTROL_TESTING") != "1":
    app = create_app()
