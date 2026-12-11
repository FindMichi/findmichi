module github.com/findmichi/findmichi/client

go 1.27

toolchain go1.27.5

require (
	github.com/coder/websocket v1.8.16
	github.com/findmichi/findmichi/proto v0.0.0
	golang.org/x/sys v0.51.0
)

require (
	github.com/flynn/noise v1.1.0 // indirect
	golang.org/x/crypto v0.61.0 // indirect
)

replace github.com/findmichi/findmichi/proto => ../proto
