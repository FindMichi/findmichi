# Internet exit for native clients

A native client can send all of its internet traffic through the server ("full tunnel").
Two switches must both be on:

| Switch | Where | Default |
|---|---|---|
| Exit permission | Panel → Native devices → *Internet exit* (per device, audited as `device_exit`) | `FM_EXIT_DEFAULT` (on) for new devices |
| Exit toggle | On the device: `findmichi exit on\|off` | on |

If the administrator has not allowed the exit, the client keeps split tunnelling (only the
virtual network goes through the tunnel) and does not block anything.

## Server side

The server terminates the tunnelled packets in a userspace TCP/IP stack (gVisor netstack)
and opens a normal TCP or UDP socket for each connection or flow. The traffic therefore
leaves with the server's own address (source NAT) without kernel IP forwarding: the
container keeps `cap_drop: [ALL]`, a read-only root file system and no `/dev/net/tun`.

Every flow is checked against the same destination policy as the browser proxy:

- always blocked: loopback, link-local (including cloud metadata `169.254.169.254`),
  multicast, unspecified addresses and the virtual network itself;
- blocked while `FM_EXIT_BLOCK_PRIVATE=true` (default): RFC 1918, CGNAT, ULA,
  documentation and other special-purpose ranges, NAT64 prefixes;
- always blocked: the networks of the server's own interfaces (Docker networks) and the
  addresses of the panel and proxy host names; `FM_EXIT_BLOCK_EXTRA` adds ranges;
- blocked ports: `FM_EXIT_BLOCK_PORTS` (default `25`).

IPv4-mapped IPv6 destinations are normalised before the check. ICMP is answered only for
the gateway address (ping `10.88.0.1`); ICMP to other hosts is not forwarded.

**DNS.** The first address of the virtual network (`10.88.0.1` and `<ULA>::1`) is a DNS
forwarder (UDP and TCP port 53). It sends queries to the server's own resolver (the first
`nameserver` of the container's `/etc/resolv.conf`, or `FM_DNS_UPSTREAM=ip:port`) and
removes A/AAAA records that point into blocked ranges. This defeats DNS rebinding and hides
internal container names. No third-party resolver is used by default.

**Limits.** `FM_EXIT_MAX_FLOWS` (2048) and `FM_EXIT_MAX_FLOWS_PER_DEVICE` (512); TCP flows
close after 30 minutes idle, UDP flows after 2 minutes. When an administrator revokes the
exit permission, open flows of that device are closed immediately. `FM_EXIT_NATIVE=false`
turns the native exit off completely. Destinations are not logged.

## Client side (Linux)

When the exit is active the client:

1. **Routes everything through the tunnel** with policy routing: the client's own tunnel
   sockets carry the firewall mark `0x464d` and keep using the main table, so the route to
   the server never enters the tunnel; all other traffic uses table `17997`, whose default
   route is `fm0`. `suppress_prefixlength 0` keeps the local network reachable.
   The server host name is resolved once before DNS is redirected.
2. **Prevents DNS leaks.** With systemd-resolved it sets the tunnel resolver on `fm0` with
   the routing domain `~.`; otherwise it rewrites `/etc/resolv.conf` in place (the original
   is kept in the state file). In both cases an nftables rule rejects plain DNS (port 53)
   that would leave through any other interface.
3. **Prevents IPv6 leaks.** IPv6 is routed through the tunnel when the server assigns an
   IPv6 address; otherwise global IPv6 is rejected while the exit is on.
4. **Kill switch** (default on, `findmichi killswitch off` to opt out). An nftables table
   `inet findmichi` rejects everything that does not leave through `fm0`, except loopback,
   the marked tunnel sockets, DHCP and (with `findmichi lan on`, the default) the local
   network. It is installed before the first packet and stays while the tunnel reconnects.

### Restoring

- `findmichi down` (or `systemctl stop findmichi`) restores DNS, routes, rules, sysctl
  and the firewall exactly as before.
- Every change is recorded in `/run/findmichi/netstate.json` before it is made. After a
  crash the unit's `ExecStopPost=findmichi cleanup` restores routing and DNS but **keeps the
  kill switch** (fail closed) until the tunnel is back. `sudo findmichi cleanup --all` lifts
  it as well. A new `findmichi up` always starts by cleaning up leftovers.
- If another program rewrote `/etc/resolv.conf` meanwhile, it is left alone.

Requirements: `ip` (iproute2), `nft` (nftables), root or `CAP_NET_ADMIN`.
