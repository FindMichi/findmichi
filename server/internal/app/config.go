// SPDX-License-Identifier: AGPL-3.0-only

// Package app wires the FindMichi server: panel, API, ban ladder and browser proxy.
package app

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/findmichi/findmichi/server/internal/auth"
)

// Config is read from FM_* environment variables. There is no default server.
type Config struct {
	PublicURL     *url.URL
	ListenHTTP    string
	ListenProxy   string
	ProxyHost     string
	ProxyPort     int
	ProxyProtocol bool
	DataDir       string
	SecretKey     []byte
	SetupToken    string
	SetupFromEnv  bool
	Trusted       []*net.IPNet
	ExitDefault   bool
	BlockPrivate  bool
	BlockPorts    map[int]bool
	BlockExtra    []*net.IPNet
	ExitAllow     []*net.IPNet
	VirtualCIDR   string
	MaxDevices    int
	RetentionDays int
	LogLevel      string
	UDPListen     string
	UDPPublic     string
	// Internet exit for native clients (userspace NAT).
	ExitNative            bool
	ExitMaxFlows          int
	ExitMaxFlowsPerDevice int
	DNSUpstream           string
}

func env(k, def string) string {
	if v, ok := os.LookupEnv(k); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return def
}

// ParseCIDRs parses a comma separated list of CIDRs or bare IPs.
func ParseCIDRs(s string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !strings.Contains(p, "/") {
			if strings.Contains(p, ":") {
				p += "/128"
			} else {
				p += "/32"
			}
		}
		_, n, err := net.ParseCIDR(p)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q", p)
		}
		out = append(out, n)
	}
	return out, nil
}

// LoadConfig validates the environment; secrets missing from the environment are
// generated once and stored under the data directory with mode 0600.
func LoadConfig() (*Config, error) {
	c := &Config{}
	raw := env("FM_PUBLIC_URL", "")
	if raw == "" {
		return nil, errors.New("FM_PUBLIC_URL is required (e.g. https://vpn.example.org)")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && isLocal(u.Hostname()))) || u.Path != "" && u.Path != "/" {
		return nil, errors.New("FM_PUBLIC_URL must be an https:// origin (http only for localhost)")
	}
	u.Path = ""
	c.PublicURL = u
	c.ListenHTTP = env("FM_LISTEN_HTTP", ":8080")
	c.ListenProxy = env("FM_LISTEN_PROXY", ":3128")
	c.ProxyHost = env("FM_PROXY_PUBLIC_HOST", "")
	if c.ProxyPort, err = strconv.Atoi(env("FM_PROXY_PUBLIC_PORT", "443")); err != nil || c.ProxyPort < 1 || c.ProxyPort > 65535 {
		return nil, errors.New("FM_PROXY_PUBLIC_PORT invalid")
	}
	c.ProxyProtocol = env("FM_PROXY_PROTOCOL", "false") == "true"
	c.DataDir = env("FM_DATA_DIR", "/data")
	if err := os.MkdirAll(c.DataDir, 0o700); err != nil {
		return nil, err
	}
	sk, _, err := secretFromEnvOrFile("FM_SECRET_KEY", filepath.Join(c.DataDir, "secret.key"))
	if err != nil {
		return nil, err
	}
	if len(sk) < 32 {
		return nil, errors.New("FM_SECRET_KEY must be at least 32 characters")
	}
	c.SecretKey = []byte(sk)
	if c.SetupToken, c.SetupFromEnv, err = secretFromEnvOrFile("FM_SETUP_TOKEN", filepath.Join(c.DataDir, "setup.token")); err != nil {
		return nil, err
	}
	if c.Trusted, err = ParseCIDRs(env("FM_TRUSTED_PROXIES", "")); err != nil {
		return nil, err
	}
	c.ExitDefault = env("FM_EXIT_DEFAULT", "true") == "true"
	c.BlockPrivate = env("FM_EXIT_BLOCK_PRIVATE", "true") == "true"
	c.BlockPorts = map[int]bool{}
	for _, p := range strings.Split(env("FM_EXIT_BLOCK_PORTS", "25"), ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("FM_EXIT_BLOCK_PORTS: invalid port %q", p)
		}
		c.BlockPorts[n] = true
	}
	if c.BlockExtra, err = ParseCIDRs(env("FM_EXIT_BLOCK_EXTRA", "")); err != nil {
		return nil, err
	}
	if c.ExitAllow, err = ParseCIDRs(env("FM_EXIT_ALLOW", "")); err != nil {
		return nil, err
	}
	c.VirtualCIDR = env("FM_VIRTUAL_CIDR", "10.88.0.0/16")
	if _, _, err := net.ParseCIDR(c.VirtualCIDR); err != nil {
		return nil, errors.New("FM_VIRTUAL_CIDR invalid")
	}
	if c.MaxDevices, err = strconv.Atoi(env("FM_MAX_DEVICES", "50")); err != nil || c.MaxDevices < 1 || c.MaxDevices > 100000 {
		return nil, errors.New("FM_MAX_DEVICES invalid")
	}
	if c.RetentionDays, err = strconv.Atoi(env("FM_LOG_RETENTION_DAYS", "7")); err != nil || c.RetentionDays < 1 || c.RetentionDays > 365 {
		return nil, errors.New("FM_LOG_RETENTION_DAYS invalid")
	}
	c.LogLevel = env("FM_LOG_LEVEL", "info")
	c.UDPListen = env("FM_UDP_LISTEN", ":9443")
	if c.UDPListen != "off" {
		if _, _, err := net.SplitHostPort(c.UDPListen); err != nil {
			return nil, errors.New("FM_UDP_LISTEN must be host:port or off")
		}
	}
	c.UDPPublic = env("FM_UDP_PUBLIC", "")
	if c.UDPPublic != "" {
		h, p, err := net.SplitHostPort(c.UDPPublic)
		n, err2 := strconv.Atoi(p)
		if err != nil || err2 != nil || h == "" || n < 1 || n > 65535 {
			return nil, errors.New("FM_UDP_PUBLIC must be host:port (the UDP address clients can reach)")
		}
	}
	c.ExitNative = env("FM_EXIT_NATIVE", "true") == "true"
	if c.ExitMaxFlows, err = strconv.Atoi(env("FM_EXIT_MAX_FLOWS", "2048")); err != nil || c.ExitMaxFlows < 16 || c.ExitMaxFlows > 1000000 {
		return nil, errors.New("FM_EXIT_MAX_FLOWS invalid")
	}
	if c.ExitMaxFlowsPerDevice, err = strconv.Atoi(env("FM_EXIT_MAX_FLOWS_PER_DEVICE", "512")); err != nil || c.ExitMaxFlowsPerDevice < 8 || c.ExitMaxFlowsPerDevice > c.ExitMaxFlows {
		return nil, errors.New("FM_EXIT_MAX_FLOWS_PER_DEVICE invalid")
	}
	if v := env("FM_DNS_UPSTREAM", ""); v != "" {
		ap, err := netip.ParseAddrPort(v)
		if err != nil {
			return nil, errors.New("FM_DNS_UPSTREAM must be ip:port")
		}
		c.DNSUpstream = ap.String()
	}
	return c, nil
}

func isLocal(h string) bool { return h == "localhost" || h == "127.0.0.1" || h == "::1" }

// secretFromEnvOrFile returns the env value, or a value persisted in path (created if absent).
func secretFromEnvOrFile(key, path string) (string, bool, error) {
	if v := env(key, ""); v != "" {
		return v, true, nil
	}
	b, err := os.ReadFile(path) // #nosec G304 -- fixed path under the data dir
	if err == nil && len(strings.TrimSpace(string(b))) >= 32 {
		return strings.TrimSpace(string(b)), false, nil
	}
	v := auth.RandomToken(32)
	if err := os.WriteFile(path, []byte(v+"\n"), 0o600); err != nil {
		return "", false, err
	}
	return v, false, nil
}
