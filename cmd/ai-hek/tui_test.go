package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testTUIToken = "unit-test-token-not-a-secret-123456"

func TestTUIAPIRequests(t *testing.T) {
	var calls []string
	var bodies []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testTUIToken {
			t.Errorf("authorization = %q", r.Header.Get("Authorization"))
		}
		data, _ := io.ReadAll(r.Body)
		calls = append(calls, r.Method+" "+r.URL.Path)
		bodies = append(bodies, string(data))
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/status":
			_, _ = io.WriteString(w, `{"ready":true,"default_duration":"24h","internet":{"enabled":true,"default":true,"effective":true,"blocked":false},"workload":{"scope":"system","unit":"workload.service","slice":"ai-hek-workload.slice","anchor_ok":true,"unit_in_slice":true},"firewall":{"backend":"auto","table":"inet ai_hek","table_present":true,"managed_by_us":true},"dns":[]}`)
		case "/api/v1/targets":
			_, _ = io.WriteString(w, `{"targets":[{"id":"app","name":"app","locked":true,"default_duration":"24h","ports":[],"addresses":["192.0.2.1/32"],"resolved_ips":["192.0.2.1/32"],"dns":[],"remaining_seconds":0}]}`)
		case "/api/v1/internet":
			_, _ = io.WriteString(w, `{"enabled":true,"default":true,"effective":true,"blocked":false}`)
		default:
			_, _ = io.WriteString(w, `{}`)
		}
	}))
	defer ts.Close()

	c := &apiClient{base: ts.URL, token: testTUIToken, http: &http.Client{Timeout: time.Second}}
	api := tuiAPI{c: c}
	ctx := context.Background()
	if st, err := api.Status(ctx); err != nil || !st.Ready {
		t.Fatalf("status: %+v err=%v", st, err)
	}
	targets, err := api.Targets(ctx)
	if err != nil || len(targets) != 1 || targets[0].ID != "app" {
		t.Fatalf("targets: %+v err=%v", targets, err)
	}
	if err := api.Unlock(ctx, "app", ""); err != nil {
		t.Fatal(err)
	}
	if err := api.Unlock(ctx, "app", "1h"); err != nil {
		t.Fatal(err)
	}
	if err := api.Lock(ctx, "app"); err != nil {
		t.Fatal(err)
	}
	if err := api.Lockdown(ctx); err != nil {
		t.Fatal(err)
	}
	if err := api.SetInternet(ctx, true); err != nil {
		t.Fatal(err)
	}

	if len(calls) != 7 {
		t.Fatalf("calls = %v", calls)
	}
	if calls[2] != "POST /api/v1/targets/app/unlock" {
		t.Fatalf("unlock call = %q", calls[2])
	}
	if bodies[2] != "{}" {
		t.Fatalf("default unlock body = %q", bodies[2])
	}
	var unlockBody map[string]string
	if err := json.Unmarshal([]byte(bodies[3]), &unlockBody); err != nil || unlockBody["duration"] != "1h" {
		t.Fatalf("duration unlock body = %q err=%v", bodies[3], err)
	}
}

func TestTUIAPIHTTPS(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ready":true,"internet":{"enabled":false,"default":false,"effective":false,"blocked":false},"workload":{},"firewall":{},"dns":[]}`)
	}))
	defer ts.Close()
	c := &apiClient{base: ts.URL, token: testTUIToken, http: ts.Client()}
	if st, err := (tuiAPI{c: c}).Status(context.Background()); err != nil || !st.Ready {
		t.Fatalf("https status: %+v err=%v", st, err)
	}
}

func TestResolveTUIBaseURL(t *testing.T) {
	t.Setenv("AI_HEK_URL", "")
	if got, err := resolveTUIBaseURL(""); err != nil || got != "http://127.0.0.1:8080" {
		t.Fatalf("default = %q err=%v", got, err)
	}
	t.Setenv("AI_HEK_URL", "https://ai-hek.example:8443/")
	if got, err := resolveTUIBaseURL(""); err != nil || got != "https://ai-hek.example:8443" {
		t.Fatalf("env = %q err=%v", got, err)
	}
	if got, err := resolveTUIBaseURL("http://127.0.0.1:9000/"); err != nil || got != "http://127.0.0.1:9000" {
		t.Fatalf("flag = %q err=%v", got, err)
	}
	for _, bad := range []string{"ftp://host", "not-a-url", "http://"} {
		if _, err := resolveTUIBaseURL(bad); err == nil {
			t.Fatalf("accepted invalid URL %q", bad)
		}
	}
}

func TestResolveTUIToken(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("AI_HEK_TOKEN", testTUIToken)
	if tok, err := resolveTUIToken(""); err != nil || tok != testTUIToken {
		t.Fatalf("env token = %q err=%v", tok, err)
	}
	t.Setenv("AI_HEK_TOKEN", "")
	path := filepath.Join(dir, "ai-hek", "token")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(testTUIToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if tok, err := resolveTUIToken(""); err != nil || tok != testTUIToken {
		t.Fatalf("user token file = %q err=%v", tok, err)
	}
	other := filepath.Join(dir, "other-token")
	if err := os.WriteFile(other, []byte(testTUIToken+"-other\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if tok, err := resolveTUIToken(other); err != nil || tok != testTUIToken+"-other" {
		t.Fatalf("flag token file = %q err=%v", tok, err)
	}
	if _, err := resolveTUIToken(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing token file accepted")
	}
}

func TestResolveTUITokenMissingMessage(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("AI_HEK_TOKEN", "")
	_, err := resolveTUIToken("")
	if err == nil || !strings.Contains(err.Error(), "AI_HEK_TOKEN") {
		t.Fatalf("missing token error = %v", err)
	}
}
