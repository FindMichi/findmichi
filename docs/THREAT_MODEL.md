# Threat model (STRIDE) — M1 + M2

Scope: server, panel, device API, browser proxy, extension, installers. The native protocol (M2) will extend this document.

## Assets

Admin account and TOTP secret; device proxy credentials; pairing codes; `FM_SECRET_KEY` and setup token; the host network and its neighbours (other containers, cloud metadata); users' browsing traffic.

## Trust boundaries

1. Internet -> reverse proxy (TLS) -> panel/API (HTTP) and browser proxy (TCP).
2. Browser proxy -> internet exit (egress policy).
3. Container -> host / Docker networks.
4. Extension storage <-> extension service worker <-> panel API.

## Threats and mitigations

| STRIDE | Threat | Mitigation |
|---|---|---|
| Spoofing | Password guessing on panel | Argon2id, mandatory TOTP, ban ladder (IP /64, install ID, fingerprint), per-IP rate limit, identical error messages. |
| Spoofing | Brute-forcing pairing codes | 100-bit single-use codes with short TTL, stored hashed; ban ladder on the pairing scope. |
| Spoofing | Takeover before first admin exists | First-run wizard requires a one-time setup token; setup closes permanently after enrolment. |
| Spoofing | Forged `X-Forwarded-For` to dodge bans | Only honoured from `FM_TRUSTED_PROXIES`; right-most untrusted hop used. |
| Tampering | CSRF on admin actions | Per-session CSRF token + Origin check; `SameSite=Strict` cookies; JSON-only API. |
| Tampering | XSS in panel | `html/template` auto-escaping, CSP `script-src 'self'` without inline scripts, no `innerHTML` in extension. |
| Tampering | SQL injection | Parameterised queries only. |
| Repudiation | Unattributed admin actions | Audit log of security events and admin actions (no secrets). |
| Information disclosure | Secrets in logs or DB dump | No secrets logged; device secrets and codes stored as SHA-256 (high entropy), TOTP secret encrypted, recovery codes HMAC'd. |
| Information disclosure | Traffic content | Never logged; only per-device byte counters and last-seen. |
| Information disclosure | Phone-home | None by design; CI banned-string scan over source and artifacts. |
| DoS | Argon2 memory exhaustion | Concurrency bounded; request size limits; server timeouts. |
| DoS | Strike-table flooding with random IDs | Row cap + purge; IP key always applies. |
| Elevation | Native exit used to reach the server LAN, Docker networks or metadata | Userspace NAT re-originates each flow through the same egress policy; fixed blocks for loopback, link-local, multicast and the virtual network; DNS answers into blocked ranges are removed. |
| Information disclosure | DNS / IPv6 leaks on the client, traffic outside the tunnel after a drop | Policy routing with marked tunnel sockets, nftables DNS and IPv6 rules, kill switch (default on), state file for crash restore. |
| Elevation | SSRF via exit to metadata / internal services / neighbour containers | Egress policy checks every resolved address (anti DNS rebinding), blocks private and own-network ranges by default. |
| Elevation | Container breakout impact | Distroless non-root image, read-only root FS, all capabilities dropped, `no-new-privileges`, resource limits. |
| Elevation | Revoked device keeps access | Revocation removes credentials from memory and closes live tunnels immediately. |

## Native tunnel (M2)

| Threat | Mitigation |
|---|---|
| Spoofing a device | Noise IK mutual authentication with enrolled X25519 keys; unknown keys hit the `tunnel` ban scope |
| Replayed handshakes / packets | TAI64N per-device monotonic check; 2048-packet replay window; counters in the AEAD header |
| Handshake flooding (CPU) | mac1 checked before DH; address-bound cookies (mac2) under load; ban ladder per IP |
| Peer reaching a device outside its groups | relay checks shared ACL group for every packet; deny by default; peer lists filtered |
| Source address spoofing inside the tunnel | relay drops packets whose source is not the sender's virtual address |
| Revoked device keeps a session | revocation reloads the hub and drops sessions immediately |
| Key compromise | session keys expire after 180 s; server static key stored sealed (XChaCha20-Poly1305) in the database |
| Parser bugs | length-checked parsers, fuzz targets in CI |
| Client config theft | config file 0600, control socket 0600 under /run/findmichi, systemd unit with CAP_NET_ADMIN only |

## Residual risks / open items

- Exit abuse complaints go to the instance owner (document; admin controls exit per device).
- Cloud provider terms may forbid VPN exit traffic; owners must check.
- The extension trusts the TLS certificate of the proxy host (public CA).
- Independent review and fuzzing before the public release (M5).
