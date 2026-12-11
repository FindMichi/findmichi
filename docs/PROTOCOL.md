# FindMichi tunnel protocol v1

Native clients talk to the server with a small datagram protocol. All peer traffic is
relayed by the server (hub and spoke); the server decides who may reach whom.

## Cryptography

- Handshake: `Noise_IK_25519_ChaChaPoly_BLAKE2s` (implementation: `github.com/flynn/noise`),
  prologue `FindMichi v1`. The client knows the server static key from pairing; the server
  learns and authenticates the client static key in the first message.
- Initiation payload: a 12-byte TAI64N timestamp. The server keeps the newest timestamp per
  device and drops older or equal ones (initiation replay protection).
- Transport: ChaCha20-Poly1305 with an explicit 64-bit counter as the nonce. The 16-byte
  header (type, receiver index, counter) is authenticated as associated data. Receivers keep
  a 2048-packet sliding replay window.
- Timers: a client starts a new handshake after 120 s (or 2^60 messages); sessions are
  rejected after 180 s; idle keepalive every 15 s; a path with no answer for 35 s is redialled.

## DoS protection (cookies)

Every initiation carries `mac1` = BLAKE2s-128 keyed by BLAKE2s-256("mac1----" || server
public key). Packets with a wrong `mac1` are dropped before any Diffie-Hellman work. When
the server sees more than 50 initiations per second it also requires `mac2`, keyed by a
cookie = BLAKE2s-128(secret rotating every 2 minutes, source address). The cookie is sent
in a cookie reply sealed with XChaCha20-Poly1305 (key BLAKE2s-256("cookie--" || server
public key), associated data = the initiation's `mac1`).

Valid handshakes from keys that are not enrolled count as failures on the `tunnel` scope of
the ban ladder (per IP); banned addresses get no answer.

## Messages

| Type | Name | Layout |
|---|---|---|
| 1 | initiation | type, 3 reserved, sender index (4), Noise message 1, mac1, mac2 |
| 2 | response | type, 3 reserved, sender (4), receiver (4), Noise message 2, mac1, mac2 |
| 3 | cookie reply | type, 3 reserved, receiver (4), nonce (24), sealed cookie (32) |
| 4 | data | type, 3 reserved, receiver (4), counter (8), sealed frame |

Inner frames: `1` IP packet, `2` configuration (JSON: name, addresses, MTU, visible peers),
`3` keepalive. The MTU inside the tunnel is 1280.

## Transports

- UDP (default port 9443, `FM_UDP_LISTEN`; advertised to clients via `FM_UDP_PUBLIC`).
- WebSocket over TLS: `wss://<panel host>/api/v1/tunnel`, one binary message per datagram.
  Works through the same reverse proxy and port 443 as the panel. Clients in `auto` mode try
  UDP first and fall back to WebSocket when no handshake answer arrives.

## Addressing and ACL

Devices get an IPv4 address from `FM_VIRTUAL_CIDR` (default `10.88.0.0/16`, first host
reserved) and an IPv6 address from a random ULA /64 generated per instance. ACL groups are
deny by default: two devices can see and reach each other only when they share a group.
The server drops packets whose source address is not the sender's own address, packets to
devices outside the sender's groups, and peers outside the groups are not listed in the
configuration frame. New devices join the `default` group. Internet exit for native clients
is not part of v1 (planned for M3).

## Fuzzing

`proto/fuzz_test.go` covers all packet parsers, the responder (with valid mac1), session
decryption and the replay window. CI runs every target for 60 seconds on each push.
