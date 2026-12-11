// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"errors"
	"io"
	"net"
	"time"

	"github.com/Microsoft/go-winio"
)

// Pipe ACL: SYSTEM and Administrators full access, interactively logged-on users read
// and write (tray: status, connect, disconnect, switches). Remote (network) clients are
// rejected. Stopping the service is only possible through the service manager.
const pipeSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)"

func secureDir(dir string) error { return restrictDir(dir) }

func listenControl() (net.Listener, error) {
	return winio.ListenPipe(sockPath(), &winio.PipeConfig{SecurityDescriptor: pipeSDDL, InputBufferSize: 4096, OutputBufferSize: 65536})
}

func removeControl() {}

func allowDown(net.Conn) bool { return false }

func control(cmd string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, err := winio.DialPipeContext(ctx, sockPath())
	if err != nil {
		return nil, errors.New("tunnel is not running")
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte(cmd + "\n")); err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(c, 1<<20))
}
