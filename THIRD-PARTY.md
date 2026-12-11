# Third-party components
## Wintun (Windows client packages)

The Windows zip packages include `wintun.dll` from Wintun 0.14.1
(https://www.wintun.net), unmodified, under the "Prebuilt Binaries License"
shipped next to it as `LICENSE-wintun.txt`. The DLL is used only through its
published API. This project is not endorsed by the Wintun or WireGuard authors.

## Go libraries used by the desktop clients

golang.zx2c4.com/wireguard (MIT; tun package), golang.zx2c4.com/wireguard/windows
(MIT; winipcfg, firewall), github.com/Microsoft/go-winio (MIT),
fyne.io/systray (Apache-2.0), golang.org/x/sys (BSD-3-Clause).
