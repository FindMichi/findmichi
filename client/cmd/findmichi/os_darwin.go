// SPDX-License-Identifier: Apache-2.0
package main

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"time"
)

const defaultIfName = "utun"

const checkPerms = true

func defaultConfig() string { return "/Library/Application Support/FindMichi/config.json" }
func defaultState() string  { return "/var/run/findmichi" }
func dataDir() string       { return "/Library/Application Support/FindMichi" }
func defaultSocket() string { return "/var/run/findmichi/findmichi.sock" }

// controlGroup may use the control socket (menu-bar app, status) in addition to root.
const controlGroup = "admin"

func markControl(string, string, syscall.RawConn) error { return nil }

const plistPath = "/Library/LaunchDaemons/com.findmichi.client.plist"

const plist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>com.findmichi.client</string>
<key>ProgramArguments</key><array><string>/usr/local/bin/findmichi</string><string>up</string></array>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
<key>StandardErrorPath</key><string>/var/log/findmichi.log</string>
</dict></plist>
`

func serviceCmd(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: findmichi service install|uninstall")
	}
	switch args[0] {
	case "install":
		if err := os.WriteFile(plistPath, []byte(plist), 0o644); err != nil { // #nosec G306 -- launchd plists are world readable
			return err
		}
		_ = exec.Command("launchctl", "bootout", "system/com.findmichi.client").Run() // reinstall / upgrade
		time.Sleep(time.Second)
		return exec.Command("launchctl", "bootstrap", "system", plistPath).Run()
	case "uninstall":
		_ = exec.Command("launchctl", "bootout", "system/com.findmichi.client").Run()
		_ = exec.Command("/usr/local/bin/findmichi", "cleanup", "--all").Run()
		return os.Remove(plistPath)
	}
	return errors.New("usage: findmichi service install|uninstall")
}

func killTray() {
	_ = exec.Command("/usr/bin/pkill", "-x", "findmichi-tray").Run()
}
