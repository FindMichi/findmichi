// SPDX-License-Identifier: Apache-2.0

// Package ctl is the unprivileged side of the local control channel (tray, UI).
package ctl

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"
)

// Status is the subset of the daemon status the tray needs.
type Status struct {
	State     string `json:"state"`
	Transport string `json:"transport"`
	Error     string `json:"error,omitempty"`
	Config    struct {
		Name string `json:"name"`
		IPv4 string `json:"ipv4"`
		Exit bool   `json:"exit"`
	} `json:"config"`
	Net struct {
		Exit       string `json:"exit"`
		KillSwitch string `json:"kill_switch"`
	} `json:"net"`
}

// Allowed lists the commands the tray may send.
var Allowed = map[string]bool{"status": true, "connect": true, "disconnect": true,
	"exit on": true, "exit off": true, "killswitch on": true, "killswitch off": true}

// Path returns the control endpoint.
func Path() string {
	if p := os.Getenv("FINDMICHI_SOCKET"); p != "" {
		return p
	}
	return defaultPath
}

// Do sends one command and returns the raw answer.
func Do(cmd string) ([]byte, error) {
	if !Allowed[cmd] {
		return nil, errors.New("command not allowed")
	}
	c, err := dial(Path())
	if err != nil {
		return nil, errors.New("the FindMichi service is not running")
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte(cmd + "\n")); err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(c, 1<<20))
	if err != nil {
		return nil, err
	}
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(b, &e) == nil && e.Error != "" && cmd != "status" {
		return nil, errors.New(e.Error)
	}
	return b, nil
}

// Get returns the parsed status.
func Get() (*Status, error) {
	b, err := Do("status")
	if err != nil {
		return nil, err
	}
	var s Status
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	return &s, nil
}
