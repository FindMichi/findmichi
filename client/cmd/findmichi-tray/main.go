// SPDX-License-Identifier: Apache-2.0

// Command findmichi-tray is the unprivileged tray / menu-bar app. It talks to the
// FindMichi service over the local control channel and can open the Zen status page.
package main

import (
	_ "embed"
	"time"

	"fyne.io/systray"

	"github.com/findmichi/findmichi/client/internal/ctl"
)

//go:embed icons/template.png
var iconTemplate []byte

//go:embed icons/mark.png
var iconColor []byte

//go:embed icons/day.ico
var iconDayICO []byte

//go:embed icons/night.ico
var iconNightICO []byte

func main() { systray.Run(onReady, func() {}) }

func onReady() {
	setIcon()
	systray.SetTooltip("FindMichi")
	mStatus := systray.AddMenuItem("Connecting…", "")
	mStatus.Disable()
	systray.AddSeparator()
	mConnect := systray.AddMenuItem("Disconnect", "Pause or resume the tunnel")
	mExit := systray.AddMenuItemCheckbox("Internet exit", "Route all traffic through your server", false)
	mKS := systray.AddMenuItemCheckbox("Kill switch", "Block traffic outside the tunnel", false)
	systray.AddSeparator()
	mOpen := systray.AddMenuItem("Open FindMichi", "Status page")
	mQuit := systray.AddMenuItem("Quit", "Close this menu (the service keeps running)")
	ui := newUI()
	refresh := func() {
		st, err := ctl.Get()
		if err != nil {
			mStatus.SetTitle("Service not running")
			mConnect.Disable()
			mExit.Disable()
			mKS.Disable()
			return
		}
		if st.State == "unpaired" {
			mStatus.SetTitle("Not paired – open FindMichi")
			mConnect.Disable()
			mExit.Disable()
			mKS.Disable()
			return
		}
		mConnect.Enable()
		mExit.Enable()
		mKS.Enable()
		title := "Disconnected"
		switch st.State {
		case "connected":
			title = "Connected · " + st.Config.IPv4
			mConnect.SetTitle("Disconnect")
		case "disconnected":
			mConnect.SetTitle("Connect")
		default:
			title = "Connecting…"
			mConnect.SetTitle("Disconnect")
		}
		mStatus.SetTitle(title)
		setCheck(mExit, st.Net.Exit != "off")
		setCheck(mKS, st.Net.KillSwitch == "on")
	}
	refresh()
	tick := time.NewTicker(3 * time.Second)
	go func() {
		for {
			select {
			case <-tick.C:
				setIcon()
				refresh()
			case <-mConnect.ClickedCh:
				if st, err := ctl.Get(); err == nil && st.State == "disconnected" {
					_, _ = ctl.Do("connect")
				} else {
					_, _ = ctl.Do("disconnect")
				}
				refresh()
			case <-mExit.ClickedCh:
				toggle("exit", mExit.Checked())
				refresh()
			case <-mKS.ClickedCh:
				toggle("killswitch", mKS.Checked())
				refresh()
			case <-mOpen.ClickedCh:
				ui.open()
			case <-mQuit.ClickedCh:
				systray.Quit()
				return
			}
		}
	}()
}

func toggle(what string, checked bool) {
	v := "on"
	if checked {
		v = "off"
	}
	_, _ = ctl.Do(what + " " + v)
}

func setCheck(m *systray.MenuItem, on bool) {
	if on {
		m.Check()
	} else {
		m.Uncheck()
	}
}
