// SPDX-License-Identifier: AGPL-3.0-only

// Command findmichi-server runs the self-hosted FindMichi panel, API and browser proxy.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	proxyproto "github.com/pires/go-proxyproto"

	"github.com/findmichi/findmichi/server/internal/app"
	"github.com/findmichi/findmichi/server/internal/auth"
)

var version = "dev"

func main() {
	if len(os.Args) > 1 {
		os.Exit(cli(os.Args[1:]))
	}
	os.Exit(serve())
}

func setup() (*app.App, *app.Config, *slog.Logger, error) {
	lvl := slog.LevelInfo
	if os.Getenv("FM_LOG_LEVEL") == "debug" {
		lvl = slog.LevelDebug
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: lvl}))
	cfg, err := app.LoadConfig()
	if err != nil {
		return nil, nil, log, err
	}
	db, err := app.OpenDB(cfg.DataDir)
	if err != nil {
		return nil, nil, log, err
	}
	a, err := app.New(cfg, db, log)
	return a, cfg, log, err
}

func cli(args []string) int {
	switch args[0] {
	case "version":
		fmt.Println(version)
		return 0
	case "healthcheck":
		port := os.Getenv("FM_LISTEN_HTTP")
		if port == "" {
			port = ":8080"
		}
		_, p, _ := net.SplitHostPort(port)
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return 1
		}
		c := http.Client{Timeout: 3 * time.Second}
		r, err := c.Get("http://127.0.0.1:" + p + "/healthz") // #nosec G704 -- fixed loopback host, validated numeric port
		if err != nil || r.StatusCode != 200 {
			return 1
		}
		return 0
	}
	a, _, log, err := setup()
	if err != nil {
		log.Error("startup", "err", err)
		return 1
	}
	switch {
	case args[0] == "bans" && len(args) > 1 && args[1] == "list":
		es, _ := a.Ladder().List()
		for _, e := range es {
			fmt.Printf("%d\t%s\t%s:%s\tfails=%d\tactive=%v\tuntil=%s\n", e.ID, e.Scope, e.Kind, e.Key, e.Fails, e.Active, e.Until.UTC().Format(time.RFC3339))
		}
		return 0
	case args[0] == "bans" && len(args) > 2 && args[1] == "clear":
		id := int64(0)
		if args[2] != "all" {
			n, err := strconv.ParseInt(args[2], 10, 64)
			if err != nil || n < 1 {
				fmt.Fprintln(os.Stderr, "usage: bans clear <id|all>")
				return 2
			}
			id = n
		}
		if err := a.Ladder().Clear(id); err != nil {
			return 1
		}
		return 0
	case args[0] == "admin" && len(args) > 1 && args[1] == "recover":
		tok := auth.RandomToken(32)
		if err := a.RecoverAdmin(tok); err != nil {
			return 1
		}
		fmt.Println("Admin account removed. Open the panel and use this one-time setup token:")
		fmt.Println(tok)
		return 0
	}
	fmt.Fprintln(os.Stderr, "usage: findmichi-server [version|healthcheck|bans list|bans clear <id|all>|admin recover]")
	return 2
}

func serve() int {
	a, cfg, log, err := setup()
	if err != nil {
		log.Error("startup", "err", err)
		return 1
	}
	log.Info("starting", "version", version, "public_url", cfg.PublicURL.String())
	if !a.Enrolled() {
		if cfg.SetupFromEnv {
			log.Warn("setup pending: use the setup token from FM_SETUP_TOKEN")
		} else {
			// One-time bootstrap secret; invalid once the wizard completes (documented exception).
			log.Warn("setup pending: one-time setup token is in the data directory file setup.token (also printed once below)")
			fmt.Fprintln(os.Stderr, "FINDMICHI ONE-TIME SETUP TOKEN: "+cfg.SetupToken)
		}
	}
	panel := &http.Server{Addr: cfg.ListenHTTP, Handler: a.Handler(), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 32 << 10}
	// TLS is terminated by the reverse proxy; accept HTTP/1.1 and prior-knowledge HTTP/2
	// (Chrome negotiates h2 with HTTPS proxies when the TLS terminator offers it).
	protos := new(http.Protocols)
	protos.SetHTTP1(true)
	protos.SetUnencryptedHTTP2(true)
	px := &http.Server{Handler: a.ProxyHandler(), Protocols: protos, HTTP2: &http.HTTP2Config{MaxConcurrentStreams: 250},
		ReadHeaderTimeout: 15 * time.Second, IdleTimeout: 5 * time.Minute, MaxHeaderBytes: 32 << 10}
	ln, err := net.Listen("tcp", cfg.ListenProxy)
	if err != nil {
		log.Error("proxy listen", "err", err)
		return 1
	}
	if cfg.ProxyProtocol {
		ln = &proxyproto.Listener{Listener: ln, ReadHeaderTimeout: 5 * time.Second, ConnPolicy: func(o proxyproto.ConnPolicyOptions) (proxyproto.Policy, error) {
			h, _, _ := net.SplitHostPort(o.Upstream.String())
			if ip := net.ParseIP(h); ip != nil && app.InNets(ip, cfg.Trusted) {
				return proxyproto.REQUIRE, nil
			}
			return proxyproto.REJECT, nil
		}}
	}
	stop := make(chan struct{})
	go a.Maintenance(stop)
	go func() {
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				a.Hub().Sweep()
			}
		}
	}()
	if cfg.UDPListen != "off" {
		ua, err := net.ResolveUDPAddr("udp", cfg.UDPListen)
		if err != nil {
			log.Error("udp listen", "err", err)
			return 1
		}
		uc, err := net.ListenUDP("udp", ua)
		if err != nil {
			log.Error("udp listen", "err", err)
			return 1
		}
		defer uc.Close()
		go func() { _ = a.Hub().ServeUDP(uc) }()
		log.Info("tunnel udp listening", "addr", cfg.UDPListen)
	}
	go func() {
		if err := px.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Error("proxy", "err", err)
		}
	}()
	go func() {
		if err := panel.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Error("panel", "err", err)
			os.Exit(1)
		}
	}()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	close(stop)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = panel.Shutdown(ctx)
	_ = px.Shutdown(ctx)
	time.Sleep(200 * time.Millisecond)
	return 0
}
