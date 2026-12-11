// SPDX-License-Identifier: Apache-2.0
package main

import "os"

func cfgPath() string {
	if p := os.Getenv("FINDMICHI_CONFIG"); p != "" {
		return p
	}
	return defaultConfig()
}

func sockPath() string {
	if p := os.Getenv("FINDMICHI_SOCKET"); p != "" {
		return p
	}
	return defaultSocket()
}

func stateDir() string {
	if p := os.Getenv("FINDMICHI_STATE_DIR"); p != "" {
		return p
	}
	return defaultState()
}
