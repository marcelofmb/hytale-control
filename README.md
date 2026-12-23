# Hytale Control

A lightweight, Crafty Controller–inspired, Dockerized web control panel for self-hosting a **Hytale dedicated server** on **CasaOS**. It runs the Hytale server as a supervised subprocess inside a hardened non-root container (never mounting `/var/run/docker.sock`) and pairs with an optional **Tailscale sidecar** so friends can join privately without forwarding any router ports.

## Key Features

- **Pre-Filled Hytale Defaults:** Tuned Java 25 G1GC `START_COMMAND` generated from `MEMORY_MIN` / `MEMORY_MAX`, UDP `5520` (QUIC), and organized `/server-data` layout out of the box.
- **Server Lifecycle & Live Console:** Start, Graceful Stop (`/stop` with `SIGTERM`/`SIGKILL` escalation), Restart, Force Kill, Resource Monitor (CPU %, cgroup RAM vs. limit, disk, uptime), and live WebSocket console with command history.
- **Player Management Tab:** Live online players list parsed from console output with one-click **Kick**, **Ban**, **Op/De-op**, and **Whitelist** actions, plus persistent management for `whitelist.json`, `permissions.json`, and `bans.json`.
- **Organized File Manager (Crafty-Style):** Quick-jump tabs for `worlds`, `plugins`, `configs`, `backups`, and `logs` with breadcrumbs, folder creation, streaming file uploads/downloads, deletion (protecting root section folders), and an in-browser editor with syntax validation for **JSON**, **YAML** (`safe_load`), **TOML**, **`.properties`**, and text files.
- **One-Click Backups:** Create timestamped `.zip` archives of `/server-data/worlds` into `/server-data/backups`, download, or delete them (skipping symlinks automatically).
- **Plugins & Tailscale Networking Tab:** Upload `.jar`/`.zip` plugins, toggle enable/disable (`.disabled`), delete plugins, monitor live **Tailscale sidecar** connection status (read-only over `tailscaled.sock`), and copy a least-privilege **Node Sharing & ACL Grants policy**.
- **Built-in Mock Mode (`MOCK_SERVER=true`):** Simulates server logs, player joins, moderation commands, sample configs, and placeholder plugins so you can test the entire panel before placing real Hytale server files.

## Architecture & Directory Layout

```text
CasaOS / Docker Host
├── tailscale (tailscale/tailscale:latest)
│   ├── Owns network namespace & ports 8080/tcp (Web UI), 5520/udp (Hytale QUIC)
│   ├── Stores node identity in ./tailscale-state
│   └── Shares /var/run/tailscale/tailscaled.sock (named volume)
└── hytale-control (non-root UID 1000, cap_drop: ALL, no docker.sock)
    ├── network_mode: service:tailscale
    ├── Reads tailscaled status read-only via Unix socket
    ├── Runs FastAPI + Uvicorn (port 8080) & supervises HytaleServer.jar (Java 25)
    └── Stores everything inside /server-data:
        ├── worlds/      # World saves & per-world config.json
        ├── plugins/     # Mods & plugin .jar / .zip archives (.disabled toggle)
        ├── configs/     # config.json, server.properties, settings.yaml, player lists
        ├── backups/     # Timestamped .zip world backups
        └── logs/        # Rotated server.log & panel.log
```

## Quick Start (Docker Compose)

1. **Copy the example environment file:**
   ```bash
   cp .env.example .env
   ```
2. **Replace placeholders in `.env`:**
   - Generate `SECRET_KEY`: `openssl rand -hex 32`
   - Set a strong `ADMIN_PASSWORD` (minimum 8 characters; default placeholders fail closed).
   - Set `TS_AUTHKEY` to a tagged Tailscale auth key (`tag:hytale-server`) — or leave it blank to inspect the login URL in `docker logs hytale-tailscale`.
3. **Prepare persistent directories (UID/GID `1000` for `/server-data`):**
   ```bash
   mkdir -p ./server-data ./tailscale-state
   sudo chown -R 1000:1000 ./server-data
   ```
4. **Build and launch:**
   ```bash
   docker compose up -d --build
   ```
5. Open `http://<YOUR_SERVER_IP>:8080`, sign in, and click **Start** to test with `MOCK_SERVER=true`.

---

## CasaOS Deployment ("Install a customized app")

1. **Build the image on your CasaOS host** (or push your fork to your private registry):
   ```bash
   git clone https://github.com/<YOUR_GITHUB_USER>/hytale-control.git
   cd hytale-control
   docker build -t hytale-control:latest .
   ```
2. **Create persistent host folders:**
   ```bash
   sudo mkdir -p /DATA/AppData/hytale-control/server-data /DATA/AppData/hytale-control/tailscale-state
   sudo chown -R 1000:1000 /DATA/AppData/hytale-control/server-data
   ```
3. **Import into CasaOS:**
   - Open CasaOS → **App Store** → **Install a customized app** → click **Import**.
   - Paste or upload `docker-compose.yml`.
4. **Update volumes & environment variables before installing:**
   - **`tailscale` service:**
     - Bind `/DATA/AppData/hytale-control/tailscale-state` → `/var/lib/tailscale`.
     - Set `TS_AUTHKEY` (never commit it) and optionally adjust `TS_HOSTNAME` (default `hytale-server`).
     - Ports `8080/tcp` and `5520/udp` are published here because `hytale-control` shares `tailscale`'s network namespace.
   - **`hytale-control` service:**
     - Bind `/DATA/AppData/hytale-control/server-data` → `/server-data`.
     - Set a strong `ADMIN_PASSWORD` and random `SECRET_KEY`.
     - Adjust `MEMORY_MIN` / `MEMORY_MAX` (e.g., `4G` or `6G`) and `MEMORY_LIMIT` (e.g., `6G` or `8G`).
5. **Click Install** and open `http://<YOUR_SERVER_IP>:8080` (or `http://<TAILSCALE_HOSTNAME>:8080` from your own tailnet devices).

> **Note:** If you only want LAN access without Tailscale, remove the `tailscale` service, remove `network_mode: service:tailscale` / `depends_on` / `tailscale-sock`, and move the `ports:` block directly onto `hytale-control`.

---

## Tailscale Node Sharing & Least-Privilege ACLs

Sharing the `hytale-server` node lets friends join over WireGuard without opening router ports and without granting them access to your home LAN or your web control panel.

1. **Create a tagged Auth Key:**
   - In the Tailscale Admin Console → **Settings → Keys → Generate auth key**.
   - Enable **Tags** and attach `tag:hytale-server` (add the `tagOwners` rule below first).
   - Paste the key into `TS_AUTHKEY` in `.env` or CasaOS settings.
2. **Restrict access with Tailscale Grants (ACLs):**
   - Go to **Access Controls** in the Tailscale Admin Console and apply this policy (also copyable from the **Plugins & Network** tab in the UI):
     ```json
     {
       "tagOwners": {
         "tag:hytale-server": ["autogroup:admin"]
       },
       "grants": [
         {
           "src": ["autogroup:admin"],
           "dst": ["tag:hytale-server"],
           "ip": ["tcp:8080", "udp:5520"]
         },
         {
           "src": ["autogroup:shared"],
           "dst": ["tag:hytale-server"],
           "ip": ["udp:5520"]
         }
       ]
     }
     ```
   - `autogroup:admin` (you) can reach both the Web UI (`tcp:8080`) and the game server (`udp:5520`).
   - `autogroup:shared` (friends you share the node with) can **only** reach `udp:5520` (Hytale QUIC)—they cannot reach the admin panel or any other device on your tailnet.
3. **Share ONLY the game node:**
   - In **Machines**, open the menu next to `hytale-server` → **Share...** → send the invite link to your friends.
4. **Connect from Hytale:**
   - Friends install Tailscale, accept the share invite, then enter `<TAILSCALE_HOSTNAME>:5520` (or `<YOUR_TAILSCALE_IP>:5520`) in Hytale under **Servers → Direct Connect**.

---

## Switching from Mock Mode to the Real Hytale Server

1. Stop the mock server in the Web UI.
2. Place your official Hytale server files inside your host `server-data` directory:
   - `HytaleServer.jar`
   - `Assets.zip`
   - Optional: `HytaleServer.aot` (add `-XX:AOTCache=HytaleServer.aot` to `START_COMMAND` for faster startup)
   - Keep ownership `1000:1000`:
     ```bash
     sudo chown -R 1000:1000 /DATA/AppData/hytale-control/server-data
     ```
3. Set `MOCK_SERVER=false` in `.env` or CasaOS settings and restart the container.
4. Verify `START_COMMAND` in the **Settings** tab. The pre-filled default is:
   ```text
   java -Xms4G -Xmx4G -XX:+UseG1GC -XX:+ParallelRefProcEnabled -XX:MaxGCPauseMillis=200 -XX:+DisableExplicitGC -XX:+UseCompactObjectHeaders -jar HytaleServer.jar --assets Assets.zip --universe worlds --mods plugins --bind 0.0.0.0:5520
   ```
   *(If your Hytale version stores `config.json`, `whitelist.json`, `permissions.json`, or `bans.json` at the root of `/server-data` instead of `/server-data/configs`, Player Management automatically detects and reads root-level files first.)*
5. Click **Start**, then run `/auth login device` inside the **Live Console** to link your Hytale server account.

---

## Environment Variables Reference

| Variable | Default | Description |
| --- | --- | --- |
| `ADMIN_PASSWORD` | `change-me-in-env` | Required login password (min 8 chars; placeholders rejected). |
| `ADMIN_PASSWORD_HASH` | *(empty)* | Optional Argon2id hash (overrides `ADMIN_PASSWORD`). |
| `SECRET_KEY` | *(ephemeral if unset)* | Random cookie signing key (`openssl rand -hex 32`). |
| `MOCK_SERVER` | `true` | Run the built-in mock server instead of `START_COMMAND`. |
| `MEMORY_MIN` / `MEMORY_MAX` | `4G` / `4G` | JVM `-Xms` / `-Xmx` values used in default `START_COMMAND`. |
| `MEMORY_LIMIT` | `6G` | Docker container memory ceiling (keep headroom above `MEMORY_MAX`). |
| `WEB_BIND_IP` | `0.0.0.0` | Host interface binding for Web UI (`127.0.0.1` recommended behind TLS proxy). |
| `WEB_PORT` | `8080` | Host TCP port mapped to the Web UI. |
| `GAME_PORT` | `5520` | Host & container UDP port mapped to Hytale QUIC game traffic. |
| `START_COMMAND` | *(tuned Java 25 G1GC)* | Optional launch command override (parsed without `shell=True`). |
| `STOP_COMMAND` | `/stop` | Graceful shutdown command sent to server `stdin`. |
| `WORLD_DIR` | `worlds` | Relative folder inside `/server-data` for `.zip` backups. |
| `GRACEFUL_STOP_TIMEOUT` | `30` | Seconds before escalating shutdown to `SIGTERM` / `SIGKILL`. |
| `ALLOWED_EXECUTABLES` | `java` | Comma-separated allowlist of permitted bare executables. |
| `AUTO_START_SERVER` | `false` | Start the game server automatically when the container starts. |
| `COOKIE_SECURE` | `false` | Enable `Secure` cookie flag (set `true` behind HTTPS). |
| `SESSION_TTL_SECONDS` | `43200` | Session lifetime in seconds (default 12 hours). |
| `TRUST_PROXY` | `false` | Honor `X-Forwarded-For` (rightmost hop) only behind a trusted reverse proxy. |
| `SERVER_DATA_DIR` | `./server-data` | Host folder mounted at `/server-data`. |
| `TS_AUTHKEY` | *(empty)* | Tailscale auth key (never hardcode or commit; paste only into `.env`). |
| `TS_HOSTNAME` | `hytale-server` | Tailscale machine hostname shown in your tailnet. |
| `TS_EXTRA_ARGS` | `--advertise-tags=tag:hytale-server` | Extra flags passed to `tailscale up`. |
| `TS_HOST_STATE_DIR` | `./tailscale-state` | Host folder mounted at `/var/lib/tailscale`. |
| `TAILSCALE_SOCKET` | `/var/run/tailscale/tailscaled.sock` | Shared socket path for read-only status checks. |

---

## Security Architecture & Pre-Commit Checklist

- **Zero Docker Socket:** `hytale-control` never mounts `/var/run/docker.sock`.
- **Non-Root & Dropped Capabilities:** App runs as UID/GID `1000` with `cap_drop: [ALL]` and `no-new-privileges:true`. Only the `tailscale` sidecar receives `NET_ADMIN`, `NET_RAW`, and `/dev/net/tun`.
- **Strict Auth & Session Hygiene:** Every REST endpoint (except `/api/health` and `/api/auth/status`) and `WS /ws/console` enforces authentication. Passwords are hashed with **Argon2id**, sessions use signed `HttpOnly` `SameSite=Lax` cookies with logout revocation, login is rate-limited (5 failures / 5 min per IP), and mutations enforce `Origin` + `X-Requested-With: HytaleControl`.
- **Injection & Traversal Protections:** No `shell=True`, strict `shlex.split` + executable allowlist, JVM hook flag blocking, player name/reason regex allowlists, `realpath` + `commonpath` confinement, explicit symlink rejection across file manager/config editor/plugins/backups, and safe config parsing (`json.loads`, `yaml.safe_load`, `tomllib.loads`, `.properties` validation).
- **XSS & Browser Hardening:** Strict `textContent` rendering everywhere (zero `innerHTML`), strict CSP (`script-src 'self'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` on `/api/*`.
- **Streaming Upload Limits:** Uploads enforce a 100 MiB ceiling, sanitized single-segment filenames, and atomic temp-file replacement.

### Before Pushing to GitHub

- [ ] Confirm `.env`, `server-data/`, `tailscale-state/`, `backups/`, `*.zip`, `*.log`, `*.pem`, `*.key`, and `*.sock` are NOT staged (`git status`).
- [ ] Review `git diff --cached` for passwords, `TS_AUTHKEY` values, Discord webhook URLs, personal paths, or real IPs (including `100.x.y.z` Tailscale IPs).
- [ ] Run a secret scanner if available: `gitleaks detect --source . --verbose`.
- [ ] Replace `<YOUR_GITHUB_USER>` in `docker-compose.yml` (`x-casaos.icon`) when publishing publicly.

## License

MIT
