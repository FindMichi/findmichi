// SPDX-License-Identifier: Apache-2.0

// Package ctl is the unprivileged side of the local control channel (tray, UI).
package ctl

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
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
	return send(cmd)
}

// Pair asks the service to pair this device. The service accepts it only while it is
// not paired yet and validates the server (https only) itself.
func Pair(server, code string) error {
	for _, v := range []string{server, code} {
		if v == "" || len(v) > 200 {
			return errors.New("server and code are required")
		}
		for _, r := range v {
			if r <= ' ' || r == 0x7f {
				return errors.New("spaces are not allowed in the server or the code")
			}
		}
	}
	b, err := send("pair " + server + " " + code)
	if err != nil {
		return err
	}
	var out struct {
		Error string `json:"error"`
		Name  string `json:"name"`
	}
	if json.Unmarshal(b, &out) != nil || out.Name == "" {
		if out.Error != "" {
			return errors.New(out.Error)
		}
		return errors.New("this device is already paired; use findmichi pair as an administrator to change it")
	}
	return nil
}

func send(cmd string) ([]byte, error) {
	return doSend(cmd)
}

func doSend(cmd string) ([]byte, error) {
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
	if json.Unmarshal(b, &e) == nil && e.Error != "" && cmd != "status" && !strings.HasPrefix(cmd, "pair ") {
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
