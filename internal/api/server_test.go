package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pdostal/ai-hek/internal/app"
	"github.com/pdostal/ai-hek/internal/audit"
	"github.com/pdostal/ai-hek/internal/config"
)

const testTokenText = "unit-test-token-not-a-secret-123456"

type fakeCtrl struct {
	mu       sync.Mutex
	internet bool
	locked   bool
	calls    []string
	failErr  error
}

func (f *fakeCtrl) record(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, s)
}

func (f *fakeCtrl) Status(context.Context, time.Time) app.Status {
	return app.Status{Ready: true, Internet: app.InternetView{Enabled: f.internet, Effective: f.internet}, Firewall: app.FirewallView{Table: "inet ai_hek", TableOK: true, Managed: true}}
}
func (f *fakeCtrl) Targets(time.Time) []app.TargetView {
	return []app.TargetView{{ID: "api", Name: "api", Locked: f.locked}}
}
func (f *fakeCtrl) Target(id string, _ time.Time) (app.TargetView, error) {
	if id != "api" {
		return app.TargetView{}, app.ErrUnknownTarget
	}
	return app.TargetView{ID: id, Name: id, Locked: f.locked}, nil
}
func (f *fakeCtrl) Unlock(_ context.Context, id string, d *time.Duration, _ string) (app.TargetView, error) {
	f.record("unlock:" + id)
	if f.failErr != nil {
		return app.TargetView{}, f.failErr
	}
	if id != "api" {
		return app.TargetView{}, app.ErrUnknownTarget
	}
	f.locked = false
	return app.TargetView{ID: id, Locked: false, RemainingSeconds: 3600}, nil
}
func (f *fakeCtrl) Lock(_ context.Context, id string, _ string) error {
	f.record("lock:" + id)
	if f.failErr != nil {
		return f.failErr
	}
	if id != "api" {
		return app.ErrUnknownTarget
	}
	f.locked = true
	return nil
}
func (f *fakeCtrl) Lockdown(_ context.Context, _ string) error {
	f.record("lockdown")
	if f.failErr != nil {
		return f.failErr
	}
	f.locked = true
	return nil
}
func (f *fakeCtrl) SetInternet(_ context.Context, enabled bool, _ string) (app.InternetView, error) {
	f.record("internet")
	if f.failErr != nil {
		return app.InternetView{}, f.failErr
	}
	f.internet = enabled
	return app.InternetView{Enabled: enabled, Effective: enabled}, nil
}
func (f *fakeCtrl) Internet(time.Time) app.InternetView {
	return app.InternetView{Enabled: f.internet, Effective: f.internet}
}
func (f *fakeCtrl) Events(int) []audit.Event {
	return []audit.Event{{Type: "unlock", Target: "api", Message: "test"}}
}
func (f *fakeCtrl) RecordAuthFailure(string, string) { f.record("auth_failure") }

func newTestServer(t *testing.T) (*Server, *fakeCtrl, *httptest.Server) {
	t.Helper()
	cfg := config.Defaults()
	cfg.Auth.SessionDuration = config.Duration{Duration: time.Hour}
	fc := &fakeCtrl{internet: true, locked: true}
	s := New(cfg, fc, testTokenText, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), time.Now)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return s, fc, ts
}

func doReq(t *testing.T, ts *httptest.Server, method, path, body string, hdr map[string]string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, data
}

func TestBearerAuthAndSecurityHeaders(t *testing.T) {
	_, fc, ts := newTestServer(t)
	resp, body := doReq(t, ts, "GET", "/api/v1/status", "", nil)
	if resp.StatusCode != 401 || !strings.Contains(string(body), `"code":"unauthorized"`) {
		t.Fatalf("unauthenticated: %d %s", resp.StatusCode, body)
	}
	if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("missing security header: %q", got)
	}
	resp, _ = doReq(t, ts, "GET", "/api/v1/status", "", map[string]string{"Authorization": "Bearer wrong-token"})
	if resp.StatusCode != 401 {
		t.Fatalf("wrong bearer: %d", resp.StatusCode)
	}
	h := map[string]string{"Authorization": "Bearer " + testTokenText}
	resp, body = doReq(t, ts, "GET", "/api/v1/status", "", h)
	if resp.StatusCode != 200 || !strings.Contains(string(body), `"ready":true`) {
		t.Fatalf("bearer status: %d %s", resp.StatusCode, body)
	}
	resp, body = doReq(t, ts, "POST", "/api/v1/targets/api/unlock", `{"duration":"1h"}`, h)
	if resp.StatusCode != 200 || !strings.Contains(string(body), `"locked":false`) {
		t.Fatalf("bearer unlock: %d %s", resp.StatusCode, body)
	}
	fc.mu.Lock()
	defer fc.mu.Unlock()
	if len(fc.calls) == 0 || fc.calls[len(fc.calls)-1] != "unlock:api" {
		t.Fatalf("unlock not recorded: %v", fc.calls)
	}
}

func login(t *testing.T, ts *httptest.Server, token string) ([]*http.Cookie, int) {
	t.Helper()
	resp, body := doReq(t, ts, "POST", "/api/v1/session", `{"token":"`+token+`"}`, map[string]string{"Origin": ts.URL})
	if resp.StatusCode != 200 {
		return nil, resp.StatusCode
	}
	if !strings.Contains(string(body), "expires_at") {
		t.Fatalf("login body: %s", body)
	}
	return resp.Cookies(), resp.StatusCode
}

func cookieHeader(cookies []*http.Cookie, withCSRF bool) map[string]string {
	parts := []string{}
	csrf := ""
	for _, c := range cookies {
		if c.Name == "ai_hek_session" {
			parts = append(parts, c.Name+"="+c.Value)
		}
		if c.Name == "ai_hek_csrf" {
			csrf = c.Value
			if withCSRF {
				parts = append(parts, c.Name+"="+c.Value)
			}
		}
	}
	h := map[string]string{"Cookie": strings.Join(parts, "; ")}
	if withCSRF {
		h["X-CSRF-Token"] = csrf
	}
	return h
}

func TestPersistedSessionAcrossServerRestart(t *testing.T) {
	cfg := config.Defaults()
	cfg.Auth.SessionDuration = config.Duration{Duration: time.Hour}
	cfg.Auth.SessionFile = filepath.Join(t.TempDir(), "sessions.json")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	newServer := func() *httptest.Server {
		s := New(cfg, &fakeCtrl{internet: true, locked: true}, testTokenText, nil, log, time.Now)
		ts := httptest.NewServer(s.Handler())
		t.Cleanup(ts.Close)
		return ts
	}
	ts1 := newServer()
	cookies, code := login(t, ts1, testTokenText)
	if code != 200 {
		t.Fatalf("login: %d", code)
	}
	ts2 := newServer()
	resp, _ := doReq(t, ts2, "GET", "/api/v1/status", "", cookieHeader(cookies, false))
	if resp.StatusCode != 200 {
		t.Fatalf("session not restored: %d", resp.StatusCode)
	}
	resp, _ = doReq(t, ts2, "DELETE", "/api/v1/session", "", cookieHeader(cookies, true))
	if resp.StatusCode != 204 {
		t.Fatalf("logout: %d", resp.StatusCode)
	}
	ts3 := newServer()
	resp, _ = doReq(t, ts3, "GET", "/api/v1/status", "", cookieHeader(cookies, false))
	if resp.StatusCode != 401 {
		t.Fatalf("logged-out session restored: %d", resp.StatusCode)
	}
}

func TestReloadEndpointAuthCSRFAndErrors(t *testing.T) {
	s, _, ts := newTestServer(t)
	actor := ""
	s.SetReloader(func(_ context.Context, a string) (app.ReloadResult, error) {
		actor = a
		return app.ReloadResult{Targets: 4, Hostnames: 2, DefaultDuration: "24h"}, nil
	})
	resp, body := doReq(t, ts, "POST", "/api/v1/reload", `{}`, nil)
	if resp.StatusCode != 401 {
		t.Fatalf("unauthenticated reload: %d %s", resp.StatusCode, body)
	}
	bearer := map[string]string{"Authorization": "Bearer " + testTokenText}
	resp, body = doReq(t, ts, "POST", "/api/v1/reload", `{}`, bearer)
	if resp.StatusCode != 200 || !strings.Contains(string(body), `"status":"reloaded"`) || !strings.Contains(string(body), `"targets":4`) {
		t.Fatalf("bearer reload: %d %s", resp.StatusCode, body)
	}
	if !strings.HasPrefix(actor, "bearer:") {
		t.Fatalf("reload actor = %q", actor)
	}

	cookies, code := login(t, ts, testTokenText)
	if code != 200 {
		t.Fatalf("login: %d", code)
	}
	resp, body = doReq(t, ts, "POST", "/api/v1/reload", `{}`, cookieHeader(cookies, false))
	if resp.StatusCode != 403 || !strings.Contains(string(body), `"csrf_failed"`) {
		t.Fatalf("reload without csrf: %d %s", resp.StatusCode, body)
	}
	resp, body = doReq(t, ts, "POST", "/api/v1/reload", `{}`, cookieHeader(cookies, true))
	if resp.StatusCode != 200 || !strings.HasPrefix(actor, "session:") {
		t.Fatalf("session reload: %d %s actor=%q", resp.StatusCode, body, actor)
	}

	s.SetReloader(func(context.Context, string) (app.ReloadResult, error) {
		return app.ReloadResult{}, app.ErrRestartRequired
	})
	resp, body = doReq(t, ts, "POST", "/api/v1/reload", `{}`, bearer)
	if resp.StatusCode != 409 || !strings.Contains(string(body), `"restart_required"`) {
		t.Fatalf("restart-required mapping: %d %s", resp.StatusCode, body)
	}
	s.SetReloader(func(context.Context, string) (app.ReloadResult, error) {
		return app.ReloadResult{}, app.ErrInvalidConfig
	})
	resp, body = doReq(t, ts, "POST", "/api/v1/reload", `{}`, bearer)
	if resp.StatusCode != 422 || !strings.Contains(string(body), `"invalid_config"`) {
		t.Fatalf("invalid-config mapping: %d %s", resp.StatusCode, body)
	}
}

func TestSessionLoginCSRFAndLogout(t *testing.T) {
	_, fc, ts := newTestServer(t)
	if cookies, code := login(t, ts, "wrong-token-abc"); code != 401 || len(cookies) != 0 {
		t.Fatalf("wrong login: %d cookies=%d", code, len(cookies))
	}
	cookies, code := login(t, ts, testTokenText)
	if code != 200 || len(cookies) != 2 {
		t.Fatalf("login: %d cookies=%d", code, len(cookies))
	}
	for _, c := range cookies {
		if c.Name == "ai_hek_session" && (!c.HttpOnly || c.SameSite != http.SameSiteStrictMode) {
			t.Fatalf("session cookie not hardened: %+v", c)
		}
	}
	// GET works with just the session cookie.
	resp, _ := doReq(t, ts, "GET", "/api/v1/status", "", cookieHeader(cookies, false))
	if resp.StatusCode != 200 {
		t.Fatalf("session GET: %d", resp.StatusCode)
	}
	// Mutation without CSRF is rejected and does not reach the controller.
	resp, body := doReq(t, ts, "POST", "/api/v1/targets/api/unlock", `{"duration":"1h"}`, cookieHeader(cookies, false))
	if resp.StatusCode != 403 || !strings.Contains(string(body), `"csrf_failed"`) {
		t.Fatalf("missing csrf: %d %s", resp.StatusCode, body)
	}
	// With CSRF header it succeeds.
	resp, _ = doReq(t, ts, "POST", "/api/v1/targets/api/unlock", `{"duration":"1h"}`, cookieHeader(cookies, true))
	if resp.StatusCode != 200 {
		t.Fatalf("session unlock: %d", resp.StatusCode)
	}
	// Logout requires CSRF too, then session is dead.
	resp, _ = doReq(t, ts, "DELETE", "/api/v1/session", "", cookieHeader(cookies, false))
	if resp.StatusCode != 403 {
		t.Fatalf("logout without csrf: %d", resp.StatusCode)
	}
	resp, _ = doReq(t, ts, "DELETE", "/api/v1/session", "", cookieHeader(cookies, true))
	if resp.StatusCode != 204 {
		t.Fatalf("logout: %d", resp.StatusCode)
	}
	resp, _ = doReq(t, ts, "GET", "/api/v1/status", "", cookieHeader(cookies, false))
	if resp.StatusCode != 401 {
		t.Fatalf("session survived logout: %d", resp.StatusCode)
	}
	fc.mu.Lock()
	if len(fc.calls) == 0 {
		t.Fatal("no controller calls")
	}
	fc.mu.Unlock()
}

func TestLoginRateLimitAndOrigin(t *testing.T) {
	_, _, ts := newTestServer(t)
	resp, _ := doReq(t, ts, "POST", "/api/v1/session", `{"token":"x"}`, map[string]string{"Origin": "https://evil.example"})
	if resp.StatusCode != 403 {
		t.Fatalf("cross-origin login: %d", resp.StatusCode)
	}
	for i := 0; i < 5; i++ {
		resp, _ = doReq(t, ts, "POST", "/api/v1/session", `{"token":"bad-token-xxxxxxxx"}`, map[string]string{"Origin": ts.URL})
		if resp.StatusCode != 401 {
			t.Fatalf("attempt %d: %d", i, resp.StatusCode)
		}
	}
	resp, body := doReq(t, ts, "POST", "/api/v1/session", `{"token":"bad-token-xxxxxxxx"}`, map[string]string{"Origin": ts.URL})
	if resp.StatusCode != 429 || resp.Header.Get("Retry-After") == "" || !strings.Contains(string(body), `"rate_limited"`) {
		t.Fatalf("rate limit: %d %s", resp.StatusCode, string(body))
	}
}

func TestRequestValidationAndErrorMapping(t *testing.T) {
	_, fc, ts := newTestServer(t)
	h := map[string]string{"Authorization": "Bearer " + testTokenText}
	cases := []struct {
		method, path, body string
		want               int
		code               string
	}{
		{"POST", "/api/v1/targets/api/unlock", `{"duration":"nonsense"}`, 422, "invalid_duration"},
		{"POST", "/api/v1/targets/api/unlock", `{"bogus":true}`, 400, "invalid_json"},
		{"POST", "/api/v1/targets/api/unlock", `{"duration":"1h"} trailing`, 400, "invalid_json"},
		{"POST", "/api/v1/targets/missing/unlock", `{"duration":"1h"}`, 404, "unknown_target"},
		{"PUT", "/api/v1/internet", `{}`, 400, "invalid_json"},
		{"PUT", "/api/v1/internet", `{"enabled":false}`, 200, ""},
		{"GET", "/api/v1/events?limit=0", ``, 400, "invalid_limit"},
		{"GET", "/api/v1/events?limit=5", ``, 200, ""},
	}
	for _, tc := range cases {
		resp, body := doReq(t, ts, tc.method, tc.path, tc.body, h)
		if resp.StatusCode != tc.want {
			t.Errorf("%s %s: status %d want %d body=%s", tc.method, tc.path, resp.StatusCode, tc.want, body)
		}
		if tc.code != "" && !strings.Contains(string(body), `"code":"`+tc.code+`"`) {
			t.Errorf("%s %s: body %s missing code %s", tc.method, tc.path, body, tc.code)
		}
	}
	// Non-JSON content type is rejected.
	req, _ := http.NewRequest("PUT", ts.URL+"/api/v1/internet", bytes.NewBufferString(`{"enabled":true}`))
	req.Header.Set("Authorization", "Bearer "+testTokenText)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 415 {
		t.Fatalf("form content-type: %d", resp.StatusCode)
	}
	// Controller failure maps to structured error.
	fc.failErr = context.DeadlineExceeded
	resp2, body := doReq(t, ts, "PUT", "/api/v1/internet", `{"enabled":true}`, h)
	if resp2.StatusCode != 504 || !strings.Contains(string(body), `"timeout"`) {
		t.Fatalf("timeout mapping: %d %s", resp2.StatusCode, body)
	}
}

func TestHealthAndReadyz(t *testing.T) {
	_, _, ts := newTestServer(t)
	for _, p := range []string{"/healthz", "/readyz"} {
		resp, body := doReq(t, ts, "GET", p, "", nil)
		if resp.StatusCode != 200 {
			t.Fatalf("%s: %d %s", p, resp.StatusCode, body)
		}
		var v map[string]string
		if err := json.Unmarshal(body, &v); err != nil || v["status"] == "" {
			t.Fatalf("%s: bad json %s", p, body)
		}
	}
}
