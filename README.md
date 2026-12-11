# FindMichi VPN

[Türkçe](docs/tr/README.md)

FindMichi is a fully open-source, **self-hosted** VPN. You run the server on your own
machine (a VPS, a home server or a PC); nothing ever connects to a central service.

- **Server + admin panel**: one container, SQLite, TOTP two-factor login, escalating ban ladder.
- **Browser extension** (Chrome, Manifest V3): routes the browser through your server's
  authenticated HTTPS proxy. No virtual IP.
- **Native clients** (Windows, macOS, Linux): virtual IPs, device-to-device access and an
  internet exit. *Planned, see the roadmap.*

## Principles

- **Self-hosted only.** No default server, no telemetry, no licence check, no update check,
  no central relay. CI enforces that no private host names or third-party lookup services
  are embedded in the code.
- **Proven cryptography only.** No home-made primitives. Everything, including the crypto, is open.
- **Secure by default.** Built against OWASP Top 10 / ASVS 5.0 (Level 2, Level 3 for
  authentication, cryptography and access control). See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Community commitment

The FindMichi core will always remain open source. No feature will ever be removed from
the open-source edition to push people towards a paid offering. Any commercial offering
(hosting, support or a commercial licence) is an addition, never a subtraction.

## Status

| Milestone | Scope | State |
|---|---|---|
| M0 | Repository, licences, CLA, CI, threat model | done |
| M1 | Server, panel, 2FA, ban ladder, pairing, extension proxy, installers | done |
| M2 | Own protocol (Noise IK), Linux client, relay, ACL groups | done |
| M3 | Internet exit for native clients, leak protection, kill switch | done |
| M4 | Windows + macOS clients, tray, Zen UI, msi + dmg installers ([docs/CLIENTS.md](docs/CLIENTS.md)) | done (preview, unsigned) |
| M5 | Hardening, independent review, public release | planned |

## Install

See [docs/INSTALL.md](docs/INSTALL.md): Coolify, Docker Compose or `install.sh`.

## Repository layout and licences

| Path | Contents | Licence |
|---|---|---|
| `server/` | Server, panel, proxy | AGPL-3.0-only |
| `proto/` | Shared protocol package | Apache-2.0 |
| `client/` | Native clients | Apache-2.0 |
| `extension/` | Chrome extension | Apache-2.0 |
| `site/` | Static project website | Apache-2.0 |
| `deploy/`, `scripts/`, `docs/` | Installers, tooling, docs | Apache-2.0 |

See [LICENSE.md](LICENSE.md). Contributions require the [CLA](CLA.md); see [CONTRIBUTING.md](CONTRIBUTING.md).
Security issues: [SECURITY.md](SECURITY.md).
