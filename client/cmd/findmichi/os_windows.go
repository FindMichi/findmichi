// SPDX-License-Identifier: Apache-2.0
package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const defaultIfName = "findmichi"

// Windows file modes do not express ACLs; the data directory gets an explicit DACL.
const checkPerms = false

func programData() string {
	if p := os.Getenv("ProgramData"); p != "" {
		return filepath.Join(p, "FindMichi")
	}
	return `C:\ProgramData\FindMichi`
}

func defaultConfig() string { return filepath.Join(programData(), "config.json") }
func defaultState() string  { return filepath.Join(programData(), "state") }
func dataDir() string       { return programData() }
func defaultSocket() string { return `\\.\pipe\findmichi` }

func markControl(string, string, syscall.RawConn) error { return nil }

// restrictDir limits the data directory to SYSTEM and Administrators (it holds the key).
func restrictDir(dir string) error {
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

const serviceName = "FindMichi"

type winService struct{}

func (winService) Execute(_ []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	s <- svc.Status{State: svc.StartPending}
	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- up(stop) }()
	s <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			if err != nil {
				return true, 1
			}
			return false, 0
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				s <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				s <- svc.Status{State: svc.StopPending}
				close(stop)
				select {
				case <-done:
				case <-time.After(20 * time.Second):
				}
				return false, 0
			}
		}
	}
}

// runAsService is called from main before argument parsing.
func runAsService() bool {
	is, err := svc.IsWindowsService()
	if err != nil || !is {
		return false
	}
	_ = svc.Run(serviceName, winService{})
	return true
}

func serviceCmd(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: findmichi service install|uninstall")
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	switch args[0] {
	case "install":
		if s, err := m.OpenService(serviceName); err == nil { // already installed (repair, upgrade)
			defer s.Close()
			if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
				return err
			}
			return nil
		}
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		s, err := m.CreateService(serviceName, exe, mgr.Config{DisplayName: "FindMichi VPN", StartType: mgr.StartAutomatic,
			// A service SID is needed to own the WFP filters (kill switch).
			SidType:     windows.SERVICE_SID_TYPE_UNRESTRICTED,
			Description: "FindMichi VPN client (tunnel, routes, DNS, kill switch)"}, "up")
		if err != nil {
			return err
		}
		defer s.Close()
		_ = s.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 5 * time.Second}}, 86400)
		return s.Start()
	case "uninstall":
		s, err := m.OpenService(serviceName)
		if err != nil {
			return err
		}
		defer s.Close()
		_, _ = s.Control(svc.Stop)
		time.Sleep(3 * time.Second)
		return s.Delete()
	}
	return errors.New("usage: findmichi service install|uninstall")
}

// killTray stops the tray app of every session so its files can be removed.
func killTray() {
	_ = exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "taskkill.exe"), "/F", "/IM", "findmichi-tray.exe").Run() // #nosec G204 G702 -- fixed arguments, system directory
}
