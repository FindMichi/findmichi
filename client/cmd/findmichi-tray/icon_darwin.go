// SPDX-License-Identifier: Apache-2.0
package main

import "fyne.io/systray"

// The template image follows the menu-bar appearance (day and night) automatically.
func setIcon() { systray.SetTemplateIcon(iconTemplate, iconColor) }
