package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/pdostal/ai-hek/internal/access"
	"github.com/pdostal/ai-hek/internal/api"
	"github.com/pdostal/ai-hek/internal/app"
	"github.com/pdostal/ai-hek/internal/auth"
	"github.com/pdostal/ai-hek/internal/buildinfo"
	"github.com/pdostal/ai-hek/internal/config"
	"github.com/pdostal/ai-hek/internal/dns"
	"github.com/pdostal/ai-hek/internal/firewall"
	"github.com/pdostal/ai-hek/internal/web"
	"github.com/pdostal/ai-hek/internal/workload"
)

func logLevel(s string) slog.Level {
	switch s {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

func newLogger(levelVar *slog.LevelVar) *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: levelVar}))
}

func newLoggerLevel(level string) *slog.Logger {
	var lv slog.LevelVar
	lv.Set(logLevel(level))
	return newLogger(&lv)
}

func cmdServe(args []string) int {
	fs := flag.NewFlagSet("server", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "configuration file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfgFile := config.Path(*cfgPath)
	cfg, err := config.Load(cfgFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ai-hek:", err)
		return 1
	}
	levelVar := new(slog.LevelVar)
	levelVar.Set(logLevel(cfg.Logging.Level))
	log := newLogger(levelVar)
	token, source, err := auth.ResolveToken(cfg.Auth.TokenFile, os.Getenv)
	if err != nil {
		log.Error("authentication configuration invalid", "error", err)
		return 1
	}
	cat, err := access.NewCatalog(cfg)
	if err != nil {
		log.Error("configuration invalid", "error", err)
		return 1
	}
	var querier dns.Querier
	client, err := dns.NewClient(cfg.DNS.Resolvers, cfg.DNS.QueryTimeout.Duration)
	if err != nil {
		if len(cat.Hostnames()) > 0 {
			log.Warn("DNS client unavailable; DNS-backed names will remain unresolved", "error", err)
		}
	} else {
		querier = client
	}
	dnsMgr := dns.NewManager(dns.Config{
		RefreshInterval: cfg.DNS.RefreshInterval.Duration,
		QueryTimeout:    cfg.DNS.QueryTimeout.Duration,
		RespectTTL:      cfg.DNS.RespectTTL,
	}, querier, time.Now, log)
	dnsMgr.SetNames(cat.Hostnames())

	nftBackend := &firewall.Nft{}
	ctrl, err := app.NewController(app.Options{
		Config: cfg, Catalog: cat, DNS: dnsMgr, Firewall: nftBackend, Log: log,
		Resolver: workload.Resolver{
			Scope: cfg.Workload.Scope, User: cfg.Workload.User, Slice: cfg.Workload.Slice, Unit: cfg.Workload.Unit,
		},
	})
	if err != nil {
		log.Error("controller initialization failed", "error", err)
		return 1
	}

	var reloadMu sync.Mutex
	reload := func(ctx context.Context, actor string) (app.ReloadResult, error) {
		reloadMu.Lock()
		defer reloadMu.Unlock()
		rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		newCfg, err := config.Load(cfgFile)
		if err != nil {
			err = fmt.Errorf("%w: %v", app.ErrInvalidConfig, err)
			ctrl.RecordReloadFailure(actor, err.Error())
			return app.ReloadResult{}, err
		}
		res, err := ctrl.Reload(rctx, newCfg, actor)
		if err != nil {
			ctrl.RecordReloadFailure(actor, err.Error())
			return app.ReloadResult{}, err
		}
		levelVar.Set(logLevel(newCfg.Logging.Level))
		return res, nil
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	sighup := make(chan os.Signal, 1)
	signal.Notify(sighup, syscall.SIGHUP)
	defer signal.Stop(sighup)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-sighup:
				_, _ = reload(ctx, "signal:sighup")
			}
		}
	}()
	if err := ctrl.Start(ctx); err != nil {
		log.Warn("initial enforcement not ready; will retry", "error", err)
	}

	srvAPI := api.New(cfg, ctrl, token, web.Handler(), log, time.Now)
	srvAPI.SetReloader(reload)
	httpSrv := &http.Server{
		Addr:              cfg.Server.Listen,
		Handler:           srvAPI.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	ln, err := net.Listen("tcp", cfg.Server.Listen)
	if err != nil {
		log.Error("listen failed", "address", cfg.Server.Listen, "error", err)
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		ctrl.Shutdown(shutdownCtx)
		cancel()
		return 1
	}
	log.Info("ai-hek listening", "address", ln.Addr().String(), "version", buildinfo.Version, "token_source", source, "targets", len(cat.Targets))

	errCh := make(chan error, 1)
	go func() { errCh <- httpSrv.Serve(ln) }()
	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("http server failed", "error", err)
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			ctrl.Shutdown(shutdownCtx)
			cancel()
			return 1
		}
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		log.Warn("http shutdown error", "error", err)
	}
	// Leave baseline-only, internet-off kernel state after a clean stop.
	ctrl.Shutdown(shutdownCtx)
	return 0
}
