# findmichi (Linux client, Apache-2.0)

```sh
go build -o findmichi ./cmd/findmichi
sudo install -m 0755 findmichi /usr/local/bin/
sudo findmichi pair https://vpn.example.org XXXXX-XXXXX-XXXXX-XXXXX   # code from the panel
sudo install -m 0644 packaging/findmichi.service /etc/systemd/system/
sudo systemctl enable --now findmichi
findmichi status        # needs root (control socket is 0600)
findmichi peers
sudo findmichi down
```

The configuration (including the device private key) is stored in
`/etc/findmichi/config.json` with mode 0600. `--transport auto|udp|ws` on `pair` selects the
transport; `auto` tries UDP first and falls back to WebSocket over TLS (443).
Internet exit, DNS and IPv6 leak protection and the kill switch are described in
[docs/EXIT.md](../docs/EXIT.md).

Windows and macOS clients follow in later milestones.
