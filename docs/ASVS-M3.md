# ASVS 5.0 notes — M3 (internet exit)

| Area | Requirement focus | Implementation |
|---|---|---|
| V8 Authorization (L3) | Deny by default, server-side enforcement | exit only for devices with the admin permission; checked for every packet in the hub; revocation closes open flows; absent virtual addresses never reach the exit |
| SSRF (Top 10 A10) | No access to internal resources | shared egress policy with the browser proxy (private, loopback, link-local, metadata, ULA, NAT64, own interfaces/Docker networks, own host names); IPv4-mapped IPv6 normalised; fixed blocks independent of configuration (loopback, link-local, multicast, virtual network) |
| SSRF / DNS rebinding | Resolver cannot be used to map internal names | DNS forwarder strips A/AAAA answers in blocked ranges; only the gateway address answers DNS |
| V1/V2 Validation | Strict parsing | packets validated by the netstack header checks and size limits; DNS queries must parse, carry one question and be ≤ 4096 bytes; client config values validated before they reach `ip`/`nft`/`resolvectl` (interface name regex, netip values only, no shell) |
| V13 Configuration (L3) | Least privilege | userspace NAT keeps `cap_drop: [ALL]`, read-only root, no tun device; client unit limited to `CAP_NET_ADMIN`, writable paths limited to `/run/findmichi`, `/etc/findmichi`, `/etc/resolv.conf` |
| V14 Data protection | No traffic logging | destinations and payloads are not logged; only the admin permission change is audited |
| V16 Logging | Audit trail | `device_exit` (actor, IP, device, kind, value) |
| V3/V50 Web frontend | CSRF and origin | `POST /native/{id}/exit` uses the existing CSRF token and Origin check |
| Resilience | DoS | per-server and per-device flow limits, idle timeouts, bounded buffers (64 KiB default, 512 KiB max per TCP direction), 256 pending TCP handshakes |
| Client safety | Fail closed | kill switch installed before the first packet; state file written before each change; crash keeps the kill switch, restores routing/DNS |
