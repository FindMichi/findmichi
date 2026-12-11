# ASVS 5.0 notes — M2 (native tunnel)

| Area | Requirement focus | Implementation |
|---|---|---|
| V11 Cryptography (L3) | Vetted algorithms and libraries only | Noise IK via flynn/noise, x/crypto BLAKE2s, ChaCha20-Poly1305, XChaCha20-Poly1305; no custom primitives |
| V11 | Nonce uniqueness | explicit monotonically increasing 64-bit counters, sessions rejected before wrap |
| V11 | Key storage | server static key sealed at rest; client key in a 0600 file |
| V6/V7 Authentication & sessions (L3) | Mutual authentication, replay resistance | static-key authentication, TAI64N check, replay window, 180 s session lifetime |
| V8 Authorization (L3) | Deny by default, enforced server side | ACL groups checked for every relayed packet; peer lists filtered; source address enforced |
| V2 Validation | Strict input handling | length-checked parsers; public keys validated (32 bytes, non-zero); group names `[a-z0-9_-]{1,32}`; IDs parsed as integers |
| V4 API | Same pairing API, ban ladder | `kind=native` pairing reuses single-use codes and the `pair` ladder; handshakes from unknown keys use the `tunnel` ladder scope |
| V3/V50 Web frontend | CSRF and origin checks | `/acl` and `/native` mutations use the existing CSRF token and Origin check |
| V16 Logging | Audit trail | pairing, revocation, ACL changes and unknown-key handshakes are written to the audit log, without key material |
| Resilience | DoS | mac1 before DH, cookies under load, packet size limits, per-IP ban |
