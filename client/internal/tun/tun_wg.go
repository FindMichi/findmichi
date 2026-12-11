// SPDX-License-Identifier: Apache-2.0

//go:build windows || darwin

package tun

import (
	"errors"
	"sync"

	wgtun "golang.zx2c4.com/wireguard/tun"
)

// offset leaves room for the 4-byte utun header on macOS.
const offset = 16

// Device is an open tunnel interface (utun on macOS, Wintun on Windows).
type Device struct {
	dev  wgtun.Device
	name string
	rmu  sync.Mutex
	rbuf [1][]byte
	rsz  [1]int
	wmu  sync.Mutex
	wbuf []byte
}

// OpenDevice creates the interface. On macOS the kernel picks the utun number.
func OpenDevice(name string) (*Device, error) {
	d, err := wgtun.CreateTUN(platformName(name), 1280)
	if err != nil {
		return nil, err
	}
	n, err := d.Name()
	if err != nil {
		_ = d.Close()
		return nil, err
	}
	t := &Device{dev: d, name: n, wbuf: make([]byte, offset+65535)}
	t.rbuf[0] = make([]byte, offset+65535)
	return t, nil
}

// Name returns the interface name chosen by the system.
func (t *Device) Name() string { return t.name }

func (t *Device) Read(p []byte) (int, error) {
	t.rmu.Lock()
	defer t.rmu.Unlock()
	n, err := t.dev.Read(t.rbuf[:], t.rsz[:], offset)
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, nil
	}
	if t.rsz[0] > len(p) {
		return 0, errors.New("tun: packet larger than buffer")
	}
	return copy(p, t.rbuf[0][offset:offset+t.rsz[0]]), nil
}

func (t *Device) Write(p []byte) (int, error) {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	if len(p) > len(t.wbuf)-offset {
		return 0, errors.New("tun: packet too large")
	}
	n := copy(t.wbuf[offset:], p)
	if _, err := t.dev.Write([][]byte{t.wbuf[:offset+n]}, offset); err != nil {
		return 0, err
	}
	return n, nil
}

// Close removes the interface.
func (t *Device) Close() error { return t.dev.Close() }
