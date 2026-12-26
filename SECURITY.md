# Security Policy & Threat Model

Hytale Control is designed for self-hosted deployments where an untrusted game client network and an administrative web panel share the same host.

## Security Boundaries & Design

- **Container isolation:** The control panel runs as non-root UID/GID `1000` with `cap_drop: [ALL]`, `no-new-privileges:true`, and no `/var/run/docker.sock` mount. Only the optional `tailscale` sidecar holds `NET_ADMIN`, `NET_RAW`, and `/dev/net/tun`.
- **Network exposure:** Game traffic (`5520/udp`) and the web UI (`8080/tcp`) are separated at the network layer. When sharing the Tailscale node with players, apply the least-privilege ACL grant in `README.md` so `autogroup:shared` can reach only `udp:5520`. Do **not** expose `8080/tcp` directly to the public internet without HTTPS in front of it.
- **Authentication & sessions:** Passwords are verified with Argon2id (or `ADMIN_PASSWORD_HASH`), sessions use signed `HttpOnly` `SameSite=Lax` cookies with revocation on logout, login is rate-limited, and state-changing requests enforce `Origin` + `X-Requested-With: HytaleControl`. Set `COOKIE_SECURE=true` behind a TLS reverse proxy and only set `TRUST_PROXY=true` when a trusted proxy controls `X-Forwarded-For`.
- **Subprocess & filesystem confinement:** `shell=True` is never used; `START_COMMAND` is parsed with `shlex.split`, restricted to `ALLOWED_EXECUTABLES`, and blocks dangerous JVM hook flags. File manager, config editor, plugin, and backup paths enforce `realpath` + `commonpath` confinement inside `/server-data` and reject symlinks.

## Out of Scope / Known Trade-Offs

- **TLS termination:** Built-in Uvicorn serves plain HTTP; terminate TLS with a reverse proxy (Caddy/Traefik/Nginx) or keep panel access strictly inside your private Tailscale tailnet.
- **Host compromise & game server exploits:** Container hardening limits blast radius, but a vulnerability inside the third-party `HytaleServer.jar` process still has access to `/server-data` as UID `1000`.
- **Single-admin model:** Designed for a single trusted administrator password rather than multi-user RBAC.

## Reporting a Vulnerability

If you find a security issue, please do **not** open a public issue with exploit details. Contact the maintainer via GitHub or LinkedIn (linked on [marcelofmb.github.io](https://marcelofmb.github.io/)) with reproduction steps and affected commit/file paths.
