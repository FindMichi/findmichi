# Architecture

```
 Browser + extension                 Native clients (M2+)
   HTTPS proxy, no virtual IP          TUN, virtual IP, CLI, tray
          | TLS 443                          | UDP (preferred) / TLS-WebSocket 443 (fallback)
          +---------------+     +------------+
                          v     v
                 +---------------------------+
                 |  FindMichi server (Go)    |
                 |  panel + API + TOTP 2FA   |
                 |  ban ladder, ACL          |
                 |  browser proxy + exit     |
                 |  download page            |
                 +-------------+-------------+
                               v
                           Internet
```

## Components (M1)

| Component | Notes |
|---|---|
| Panel (`server/internal/app`) | Server-rendered HTML (Go `html/template`, auto-escaping), external CSS/JS only, strict CSP. |
| Device API | `POST /api/v1/pair`, `GET /api/v1/device`, `POST /api/v1/device/unpair` (JSON, Basic auth with per-device credentials). |
| Browser proxy | Listens on `FM_LISTEN_PROXY` (default `:3128`) **behind a TLS-terminating reverse proxy** (Traefik TCP router by SNI). Supports HTTP/1.1 and HTTP/2 (h2c) `CONNECT` plus absolute-form `http://` requests. Optional PROXY protocol v2 from trusted upstreams for real client IPs. |
| Egress policy | Every destination is resolved and **all** resolved addresses are checked before dialling a checked address: private, loopback, link-local, cloud metadata, the container's own networks and the instance's own public addresses are blocked; optional port blocklist (default 25) and allow-list. |
| Storage | One SQLite file in `FM_DATA_DIR` (mode 0600). TOTP secrets encrypted with XChaCha20-Poly1305 using a key derived (HKDF-SHA256) from `FM_SECRET_KEY`. |
| Extension | Chrome MV3, TypeScript. Generic store build has an empty server field; the panel's download page serves a per-instance zip whose `config.json` holds only the public panel URL. |

## Native tunnel (M2)

- `proto/`: protocol library (handshake, sessions, frames), see `PROTOCOL.md`.
- `server/internal/tunnel`: hub with UDP listener and WebSocket endpoint `/api/v1/tunnel`,
  relay with ACL and anti-spoofing checks.
- Panel pages `/native` (devices, addresses, connection state) and `/acl` (groups).
- `client/`: Linux CLI `findmichi pair|up|down|status|peers` and a systemd unit
  (`client/packaging/findmichi.service`).

## Hostnames

An instance needs two DNS names pointing at the server, both **DNS only** (not proxied by a CDN):

- panel, e.g. `vpn.example.org` -> HTTP router -> container port 8080
- browser proxy, e.g. `px.example.org` -> TCP router (TLS terminated by the reverse proxy) -> container port 3128

## Ban ladder

Consecutive wrong attempts per key: 3 -> 1 min, 5 -> 10 min, 7 -> 1 h, 8 -> 1 day, 9 and every further -> 7 days.
Keys: client IP (IPv6 collapsed to /64), install ID and fingerprint, each counted separately. A success resets the
counters of the keys involved; counters decay after 30 days. Scopes: pairing, and panel (login, 2FA step, setup token).
Admins view and clear entries on the Bans page or with `findmichi-server bans list|clear`.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `FM_PUBLIC_URL` | required | Panel origin (`https://...`). |
| `FM_PROXY_PUBLIC_HOST` | panel host | Browser proxy host name. |
| `FM_PROXY_PUBLIC_PORT` | `443` | Browser proxy port. |
| `FM_PROXY_PROTOCOL` | `false` | Expect PROXY protocol v2 from `FM_TRUSTED_PROXIES`. |
| `FM_LISTEN_HTTP` / `FM_LISTEN_PROXY` | `:8080` / `:3128` | Internal listeners. |
| `FM_DATA_DIR` | `/data` | Database and generated secrets. |
| `FM_SECRET_KEY` | generated | Encrypts secrets at rest (min. 32 chars). |
| `FM_SETUP_TOKEN` | generated | One-time token for the first-run wizard. |
| `FM_TRUSTED_PROXIES` | empty | CIDRs allowed to set `X-Forwarded-For` / PROXY headers. |
| `FM_EXIT_DEFAULT` | `true` | Internet exit for new devices (also editable in the panel). |
| `FM_EXIT_BLOCK_PRIVATE` | `true` | Block internal ranges on the exit. |
| `FM_EXIT_BLOCK_PORTS` | `25` | Blocked destination ports. |
| `FM_EXIT_BLOCK_EXTRA` / `FM_EXIT_ALLOW` | empty | Extra blocked / allowed CIDRs. |
| `FM_VIRTUAL_CIDR` | `10.88.0.0/16` | Virtual network for native clients (M2+). |
| `FM_MAX_DEVICES` | `50` | Device limit. |
| `FM_LOG_RETENTION_DAYS` | `7` | Connection metadata retention (audit log kept min. 30 days). |
