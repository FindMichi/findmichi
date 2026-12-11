// SPDX-License-Identifier: Apache-2.0
package ctl

import (
	"context"
	"net"
	"time"

	"github.com/Microsoft/go-winio"
)

const defaultPath = `\\.\pipe\findmichi`

func dial(p string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return winio.DialPipeContext(ctx, p)
}
