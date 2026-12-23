"""Read-only Tailscale sidecar status reader over the local Unix socket."""

from __future__ import annotations

import asyncio
import http.client
import json
import socket
from pathlib import Path
from typing import Any

_MAX_STATUS_BYTES = 1 * 1024 * 1024  # 1 MiB safety limit


class _UnixHTTPConnection(http.client.HTTPConnection):
    """Minimal HTTP/1.1 client over an AF_UNIX domain socket."""

    def __init__(self, socket_path: str, timeout: float = 2.0) -> None:
        super().__init__("local-tailscaled.sock", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            sock.connect(self._socket_path)
            self.sock = sock
        except Exception:
            sock.close()
            raise


def build_acl_template(game_port: int, web_port: int = 8080) -> str:
    """Return a least-privilege Tailscale Grants policy limiting shared friends to the game port."""
    policy = {
        "tagOwners": {
            "tag:hytale-server": ["autogroup:admin"],
        },
        "grants": [
            {
                "src": ["autogroup:admin"],
                "dst": ["tag:hytale-server"],
                "ip": [f"tcp:{web_port}", f"udp:{game_port}"],
            },
            {
                "src": ["autogroup:shared"],
                "dst": ["tag:hytale-server"],
                "ip": [f"udp:{game_port}"],
            },
        ],
    }
    return json.dumps(policy, indent=2)


class TailscaleManager:
    """Queries Tailscale LocalAPI status (read-only) for the Networking tab."""

    def __init__(self, socket_path: str, hostname: str, game_port: int, web_port: int = 8080) -> None:
        self._socket_path = socket_path
        self._hostname = hostname
        self._game_port = game_port
        self._web_port = web_port

    def _base_response(self) -> dict[str, Any]:
        return {
            "connected": False,
            "socket_available": False,
            "backend_state": "NotDetected",
            "hostname": self._hostname,
            "dns_name": "",
            "tailscale_ips": [],
            "relay": "",
            "tailnet_name": "",
            "version": "",
            "online_peers": 0,
            "total_peers": 0,
            "peers": [],
            "game_port": self._game_port,
            "web_port": self._web_port,
            "acl_template": build_acl_template(self._game_port, self._web_port),
            "note": (
                "Tailscale sidecar socket was not detected. Start the stack with "
                "docker compose up -d and set TS_AUTHKEY in .env to enable private access."
            ),
        }

    def _fetch_status_sync(self) -> dict[str, Any]:
        result = self._base_response()
        sock_file = Path(self._socket_path)
        if not sock_file.exists():
            return result

        result["socket_available"] = True
        conn: _UnixHTTPConnection | None = None
        try:
            conn = _UnixHTTPConnection(self._socket_path, timeout=2.0)
            conn.request("GET", "/localapi/v0/status", headers={"Host": "local-tailscaled.sock"})
            resp = conn.getresponse()
            raw = resp.read(_MAX_STATUS_BYTES)
            if resp.status != 200:
                result["backend_state"] = f"HTTP {resp.status}"
                result["note"] = "Tailscale socket responded with an unexpected status."
                return result
            data = json.loads(raw.decode("utf-8"))
        except (OSError, ValueError, http.client.HTTPException):
            result["note"] = "Tailscale socket is present but could not be read. Verify the sidecar is running."
            return result
        finally:
            if conn is not None:
                try:
                    conn.close()
                except OSError:
                    pass

        self_node = data.get("Self") if isinstance(data.get("Self"), dict) else {}
        backend_state = str(data.get("BackendState", "Unknown"))
        dns_name = str(self_node.get("DNSName", "")).rstrip(".")
        hostname = str(self_node.get("HostName", self._hostname)) or self._hostname
        tailscale_ips = [str(ip) for ip in self_node.get("TailscaleIPs", []) if isinstance(ip, str)]
        relay = str(self_node.get("Relay", ""))

        current_tailnet = data.get("CurrentTailnet")
        tailnet_name = ""
        if isinstance(current_tailnet, dict):
            tailnet_name = str(current_tailnet.get("Name", ""))

        peers_map = data.get("Peer") if isinstance(data.get("Peer"), dict) else {}
        peers_summary: list[dict[str, Any]] = []
        online_count = 0
        for peer_info in peers_map.values():
            if not isinstance(peer_info, dict):
                continue
            online = bool(peer_info.get("Online", False))
            if online:
                online_count += 1
            peers_summary.append(
                {
                    "hostname": str(peer_info.get("HostName", "peer")),
                    "os": str(peer_info.get("OS", "")),
                    "online": online,
                    "relay": str(peer_info.get("Relay", "")),
                    "shared": bool(peer_info.get("ShareeNode", False)),
                }
            )
        peers_summary.sort(key=lambda item: (not item["online"], item["hostname"].lower()))

        connected = backend_state == "Running"
        result.update(
            {
                "connected": connected,
                "socket_available": True,
                "backend_state": backend_state,
                "hostname": hostname,
                "dns_name": dns_name,
                "tailscale_ips": tailscale_ips,
                "relay": relay,
                "tailnet_name": tailnet_name,
                "version": str(data.get("Version", "")),
                "online_peers": online_count,
                "total_peers": len(peers_summary),
                "peers": peers_summary[:50],
                "note": (
                    "Private Tailscale tunnel is active. Share only this node with friends."
                    if connected
                    else f"Tailscale state: {backend_state}. Check TS_AUTHKEY or tailscale container logs."
                ),
            }
        )
        return result

    async def get_status(self) -> dict[str, Any]:
        return await asyncio.to_thread(self._fetch_status_sync)
