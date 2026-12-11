// SPDX-License-Identifier: Apache-2.0
package main

import (
	"fyne.io/systray"
	"golang.org/x/sys/windows/registry"
)

var lastLight = -1

// setIcon follows the Windows taskbar theme (day: dark mark, night: light mark).
func setIcon() {
	light := 0
	if k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Themes\Personalize`, registry.QUERY_VALUE); err == nil {
		if v, _, err := k.GetIntegerValue("SystemUsesLightTheme"); err == nil && v == 1 {
			light = 1
		}
		_ = k.Close()
	}
	if light == lastLight {
		return
	}
	lastLight = light
	if light == 1 {
		systray.SetIcon(iconDayICO)
	} else {
		systray.SetIcon(iconNightICO)
	}
}

var _ = iconTemplate
var _ = iconColor
