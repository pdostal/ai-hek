package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/pdostal/ai-hek/internal/app"
	"github.com/pdostal/ai-hek/internal/auth"
	"github.com/pdostal/ai-hek/internal/tui"
)

type tuiAPI struct{ c *apiClient }

func (a tuiAPI) Status(ctx context.Context) (app.Status, error) {
	var st app.Status
	return st, a.c.doContext(ctx, http.MethodGet, "/api/v1/status", nil, &st)
}

func (a tuiAPI) Targets(ctx context.Context) ([]app.TargetView, error) {
	var resp struct {
		Targets []app.TargetView `json:"targets"`
	}
	if err := a.c.doContext(ctx, http.MethodGet, "/api/v1/targets", nil, &resp); err != nil {
		return nil, err
	}
	return resp.Targets, nil
}

func (a tuiAPI) Unlock(ctx context.Context, id, duration string) error {
	body := map[string]string{}
	if duration != "" {
		body["duration"] = duration
	}
	var tv app.TargetView
	return a.c.doContext(ctx, http.MethodPost, "/api/v1/targets/"+url.PathEscape(id)+"/unlock", body, &tv)
}

func (a tuiAPI) Lock(ctx context.Context, id string) error {
	var tv app.TargetView
	return a.c.doContext(ctx, http.MethodPost, "/api/v1/targets/"+url.PathEscape(id)+"/lock", map[string]any{}, &tv)
}

func (a tuiAPI) Lockdown(ctx context.Context) error {
	return a.c.doContext(ctx, http.MethodPost, "/api/v1/lockdown", map[string]any{}, nil)
}

func (a tuiAPI) SetInternet(ctx context.Context, enabled bool) error {
	var iv app.InternetView
	return a.c.doContext(ctx, http.MethodPut, "/api/v1/internet", map[string]bool{"enabled": enabled}, &iv)
}

func resolveTUIBaseURL(flagValue string) (string, error) {
	raw := strings.TrimSpace(flagValue)
	if raw == "" {
		raw = strings.TrimSpace(os.Getenv("AI_HEK_URL"))
	}
	if raw == "" {
		raw = "http://127.0.0.1:8080"
	}
	raw = strings.TrimRight(raw, "/")
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", fmt.Errorf("invalid server URL %q (use http:// or https://)", raw)
	}
	return raw, nil
}

func resolveTUIToken(flagValue string) (string, error) {
	path := strings.TrimSpace(flagValue)
	if path == "" {
		dir, err := os.UserConfigDir()
		if err != nil {
			return "", fmt.Errorf("locate user config directory: %w", err)
		}
		path = filepath.Join(dir, "ai-hek", "token")
	}
	if strings.TrimSpace(os.Getenv("AI_HEK_TOKEN")) == "" {
		if _, err := os.Stat(path); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return "", fmt.Errorf("no token configured: set AI_HEK_TOKEN or create %s", path)
			}
			return "", fmt.Errorf("token file %s: %w", path, err)
		}
	}
	tok, _, err := auth.ResolveToken(path, os.Getenv)
	if err != nil {
		return "", err
	}
	return tok, nil
}

func cmdTUI(args []string) int {
	fs := flag.NewFlagSet("ai-hek", flag.ContinueOnError)
	urlFlag := fs.String("url", "", "server base URL (default http://127.0.0.1:8080 or AI_HEK_URL)")
	tokenFile := fs.String("token-file", "", "token file (default $XDG_CONFIG_HOME/ai-hek/token)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: ai-hek [--url URL] [--token-file PATH]")
		return 2
	}
	base, err := resolveTUIBaseURL(*urlFlag)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ai-hek:", err)
		return 1
	}
	token, err := resolveTUIToken(*tokenFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ai-hek:", err)
		return 1
	}
	c := &apiClient{base: base, token: token, http: &http.Client{Timeout: 20 * time.Second}}
	color := os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := tui.Run(ctx, tuiAPI{c: c}, os.Stdin, os.Stdout, tui.Options{Refresh: 5 * time.Second, Color: color}); err != nil {
		fmt.Fprintln(os.Stderr, "ai-hek:", err)
		return 1
	}
	return 0
}
