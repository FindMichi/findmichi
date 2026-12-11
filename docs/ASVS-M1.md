# ASVS 5.0 checklist — M1 (server, panel, device API, browser proxy, extension)

Target: Level 2; Level 3 for authentication, cryptography and access control. Status: ✅ done · ⚠️ partial · ⏳ later milestone.

| Area | Requirement (summary) | Status | Implementation / evidence |
|---|---|---|---|
| V1 Encoding | Output encoding, no inline script | ✅ | `html/template` auto-escaping; CSP `script-src 'self'`; test `TestPairAndProxy` (label escaping), `TestSecurityHeaders`. |
| V1 Injection | Parameterised queries | ✅ | All SQL via `?` placeholders (`database/sql`). |
| V2 Validation | Allow-list validation, size limits | ✅ | Username regex, code normalisation, numeric/CIDR parsing, `MaxBytesReader` (16 KiB), JSON `DisallowUnknownFields`. |
| V3 Web frontend | CSP, HSTS, nosniff, frame-ancestors, Referrer-Policy, COOP/CORP | ✅ | `secure()` middleware. |
| V3 Cookies | `__Host-` prefix, `HttpOnly; Secure; SameSite=Strict` | ✅ | `setCookie()`; `TestSecurityHeaders`. |
| V4 API | JSON only, no CORS, auth on device endpoints | ✅ | `/api/v1/*` requires `application/json`; Basic auth per device; no CORS headers. |
| V6 Authentication | No default account, setup token, Argon2id, length ≥ 12, blocklist, no username in password | ✅ | `auth.HashPassword` (m=46 MiB, t=1, p=1), `CheckPasswordPolicy`; wizard closes after enrolment (`TestSetupTokenAndCSRF`). |
| V6 Brute force | Ban ladder on login, 2FA, setup token and pairing; IP /64, install ID, fingerprint | ✅ | `internal/ladder` + tests (`TestLadderSequence`, `TestDecay`, `TestKeysAndIPv6`, `TestLoginLadderAnd2FA`, `TestPairLadder`). |
| V6 MFA | Mandatory TOTP, replay protection, recovery codes (single use) | ✅ | `auth.VerifyTOTP` (±1 step, step must increase, conditional DB update); HMAC-stored recovery codes. |
| V6 Enumeration | Same error for unknown user / wrong password; dummy hash | ✅ | `loginErr`; `VerifyPassword("")`. |
| V7 Sessions | Random 256-bit IDs stored hashed, idle 30 min, absolute 12 h, new ID after 2FA, server-side logout | ✅ | `newSession`/`loadSession`; pending-2FA session cannot reach admin pages (test). |
| V8 Authorisation | Deny by default, all admin routes behind full session; device exit permission enforced server-side | ✅ | `admin()` wrapper; `exit_allowed` checked in proxy. |
| V8 CSRF | Session token + Origin check; pre-auth HMAC token | ✅ | `form()` / `admin()`; tests for cross-origin and forged tokens. |
| V9/V11 Crypto | Vetted primitives only, CSPRNG, constant-time compare, secrets encrypted at rest | ✅ | XChaCha20-Poly1305 + HKDF-SHA256, `crypto/rand`, `subtle.ConstantTimeCompare`. |
| V11 Key management | Key rotation | ⏳ | M5 (documented). |
| V12 TLS | TLS 1.2+ for panel and proxy | ✅ | Terminated by Traefik (Let's Encrypt); HSTS. |
| V13 Configuration | Non-root distroless image, read-only FS, cap_drop ALL, no-new-privileges, resource and log limits | ✅ | `Dockerfile`, `deploy/compose*.yaml`. |
| V13 Secrets | No secrets in code; generated per instance; never logged | ⚠️ | Setup token is printed once to the log when not supplied via env (one-time, invalid after enrolment, by design). |
| V14 Data protection | No telemetry, no traffic content logged, retention limits | ✅ | Only byte counters + last seen; audit/session purge job; banned-string CI scan. |
| V15 Supply chain | Pinned deps (`go.sum`, lockfile), Dependabot, govulncheck, gosec, staticcheck | ✅ | `.github/workflows/ci.yml`, `.github/dependabot.yml`. |
| V15 SBOM / signed releases | | ⏳ | M4/M5. |
| V16 Logging | Security events audited, no secrets in logs | ✅ | `audit()`; structured JSON logs. |
| SSRF (Top 10 A10) | Exit blocks private, metadata, own networks; all DNS answers checked | ✅ | `Egress.Dial`; tests for 169.254.169.254 and 10.0.0.1. |
| DAST (ZAP) | | ⏳ | To run against the test instance. |
