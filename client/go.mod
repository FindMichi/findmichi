module github.com/findmichi/findmichi/client

go 1.27

toolchain go1.27.5

require (
	fyne.io/systray v1.12.2
	github.com/Microsoft/go-winio v0.6.4
	github.com/coder/websocket v1.8.16
	github.com/findmichi/findmichi/proto v0.0.0
	golang.org/x/sys v0.51.0
	golang.zx2c4.com/wireguard v0.0.0-20261024220952-b3bc704ef0ee
	golang.zx2c4.com/wireguard/windows v1.1.1
)

require (
	github.com/flynn/noise v1.1.0 // indirect
	github.com/godbus/dbus/v5 v5.1.0 // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/net v0.64.0 // indirect
	golang.zx2c4.com/wintun v0.0.0-20230126152724-0fa3db229ce2 // indirect
)

replace github.com/findmichi/findmichi/proto => ../proto
