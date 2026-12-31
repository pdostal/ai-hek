package app

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/pdostal/ai-hek/internal/access"
	"github.com/pdostal/ai-hek/internal/config"
	"github.com/pdostal/ai-hek/internal/dns"
	"github.com/pdostal/ai-hek/internal/workload"
)

type fakeFW struct {
	mu      sync.Mutex
	scripts []string
	fail    error
	present bool
}

func (f *fakeFW) Apply(_ context.Context, script string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return f.fail
	}
	f.scripts = append(f.scripts, script)
	f.present = true
	return nil
}

func (f *fakeFW) Verify(context.Context) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.present, nil
}

func (f *fakeFW) last() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.scripts) == 0 {
		return ""
	}
	return f.scripts[len(f.scripts)-1]
}

type fakeDNS struct {
	mu    sync.Mutex
	addrs map[string][]netip.Addr
	err   error
}

func (f *fakeDNS) Query(_ context.Context, name string, qtype uint16) (dns.QueryResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return dns.QueryResult{}, f.err
	}
	var out []netip.Addr
	for _, a := range f.addrs[name] {
		if (qtype == mdns.TypeA && a.Is4()) || (qtype == mdns.TypeAAAA && a.Is6()) {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return dns.QueryResult{RCode: mdns.RcodeSuccess}, nil
	}
	return dns.QueryResult{RCode: mdns.RcodeSuccess, Addrs: out, TTL: 5 * time.Minute}, nil
}

func testHarness(t *testing.T, mutate func(*config.Config)) (*Controller, *fakeFW, *time.Time, context.Context) {
	t.Helper()
	root := t.TempDir()
	anchorRel := "system.slice/ai.slice/ai-hek.slice/ai-hek-workload.slice"
	if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(anchorRel), "workload.service"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.Workload.Unit = "workload.service"
	cfg.Workload.Scope = "system"
	cfg.Server.ManagementPorts = []int{8443}
	if mutate != nil {
		mutate(&cfg)
	}
	cat, err := access.NewCatalog(cfg)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	fq := &fakeDNS{addrs: map[string][]netip.Addr{
		"api.example.net": {netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("2001:db8::10")},
	}}
	dm := dns.NewManager(dns.Config{RefreshInterval: time.Minute, QueryTimeout: time.Second, RespectTTL: true}, fq, func() time.Time { return now }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	dm.SetNames(cat.Hostnames())
	dm.RefreshAll(context.Background())
	fw := &fakeFW{}
	ctrl, err := NewController(Options{
		Config: cfg, Catalog: cat, DNS: dm, Firewall: fw, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Resolver: workload.Resolver{Root: root, Scope: "system", Slice: cfg.Workload.Slice, Unit: cfg.Workload.Unit},
		Now:      func() time.Time { return now },
		LocalAddrs: func() ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("192.0.2.1")}, nil
		},
		MarkerPath: filepath.Join(t.TempDir(), "ready"),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	ctrl.health(ctx)
	if !ctrl.Ready() {
		t.Fatalf("controller not ready after health: %s", ctrl.readyReason)
	}
	return ctrl, fw, &now, ctx
}

func StaticTargetConfig(c *config.Config) {
	c.Targets = []config.TargetConfig{{Name: "api", Addresses: []string{"192.0.2.50/32"}, Ports: []string{"443/tcp"}}}
}

func TestUnlockLockRollbackAndExpiry(t *testing.T) {
	ctrl, fw, now, ctx := testHarness(t, StaticTargetConfig)
	baseline := fw.last()
	if !strings.Contains(baseline, "ip daddr @targets_v4 drop") || !strings.Contains(baseline, "ip daddr @mgmt_v4 tcp dport { 8080, 8443 } drop") {
		t.Fatalf("baseline missing expected rules:\n%s", baseline)
	}
	if strings.Contains(baseline, "g0_s_v4") {
		t.Fatal("locked target must not have grant set")
	}
	tv, err := ctrl.Unlock(ctx, "api", nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	if tv.Locked || tv.RemainingSeconds != 86400 {
		t.Fatalf("unexpected view: %+v", tv)
	}
	script := fw.last()
	if !strings.Contains(script, "ip daddr @g0_s_v4 tcp dport { 443 } ct label set ct label | 127 accept") || !strings.Contains(script, "192.0.2.50/32 timeout 86400s") {
		t.Fatalf("grant script wrong:\n%s", script)
	}
	// A failed firewall apply must roll back the grant and keep the previous policy.
	fw.fail = errors.New("boom")
	if err := ctrl.Lock(ctx, "api", "test"); err == nil {
		t.Fatal("lock should fail when firewall fails")
	}
	if got, err := ctrl.Target("api", *now); err != nil || got.Locked {
		t.Fatalf("rollback failed: %+v %v", got, err)
	}
	fw.fail = nil
	if err := ctrl.Lock(ctx, "api", "test"); err != nil {
		t.Fatal(err)
	}
	if got, _ := ctrl.Target("api", *now); !got.Locked {
		t.Fatal("target should be locked")
	}
	if strings.Contains(fw.last(), "g0_s_v4") {
		t.Fatal("locked script still has grant")
	}
	// Expiry is kernel time plus controller sweep.
	if _, err := ctrl.Unlock(ctx, "api", durationPtr(90*time.Second), "test"); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(91 * time.Second)
	if !ctrl.expireGrants() {
		t.Fatal("expiry did not fire")
	}
	if got, _ := ctrl.Target("api", *now); !got.Locked {
		t.Fatalf("expired target still unlocked: %+v", got)
	}
	found := false
	for _, e := range ctrl.Events(20) {
		if e.Type == "expiry" && e.Target == "api" {
			found = true
		}
	}
	if !found {
		t.Fatal("expiry audit event missing")
	}
}

func durationPtr(d time.Duration) *time.Duration { return &d }

func TestLockdownKeepsInternetAndRollsBack(t *testing.T) {
	ctrl, fw, now, ctx := testHarness(t, StaticTargetConfig)
	if _, err := ctrl.Unlock(ctx, "api", nil, "test"); err != nil {
		t.Fatal(err)
	}
	fw.fail = errors.New("boom")
	if err := ctrl.Lockdown(ctx, "test"); err == nil {
		t.Fatal("lockdown should fail when firewall fails")
	}
	if got, _ := ctrl.Target("api", *now); got.Locked {
		t.Fatal("failed lockdown must roll back grant")
	}
	fw.fail = nil
	if err := ctrl.Lockdown(ctx, "test"); err != nil {
		t.Fatal(err)
	}
	if got, _ := ctrl.Target("api", *now); !got.Locked {
		t.Fatal("grant survived lockdown")
	}
	if !ctrl.Internet(*now).Enabled || !ctrl.Internet(*now).Effective {
		t.Fatalf("lockdown changed internet: %+v", ctrl.Internet(*now))
	}
}

func TestUnresolvedTargetDoesNotBlockInternet(t *testing.T) {
	cfg := config.Defaults()
	cfg.Targets = []config.TargetConfig{{Name: "web", Addresses: []string{"api.example.net"}}}
	ctrl, _, now, ctx := testHarness(t, func(c *config.Config) { *c = cfg })
	bad := &fakeDNS{err: errors.New("resolver timeout")}
	dm := dns.NewManager(dns.Config{RefreshInterval: time.Minute, QueryTimeout: time.Second, RespectTTL: true}, bad, func() time.Time { return *now }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	dm.SetNames([]string{"api.example.net"})
	dm.RefreshAll(ctx)
	ctrl.dns = dm
	if err := ctrl.applyLocked(ctx, false); err != nil {
		t.Fatal(err)
	}
	iv := ctrl.Internet(*now)
	if !iv.Enabled || !iv.Effective || iv.Blocked {
		t.Fatalf("unresolved target must not block generic internet: %+v", iv)
	}
	if _, err := ctrl.Unlock(ctx, "web", nil, "test"); !errors.Is(err, ErrNoResolved) {
		t.Fatalf("unlock unresolved target err=%v, want ErrNoResolved", err)
	}
}

func TestUnresolvedDNSFailsClosed(t *testing.T) {
	cfg := config.Defaults()
	cfg.Network.ProtectedNetworks = append(cfg.Network.ProtectedNetworks, "protected.example.net")
	cfg.Targets = []config.TargetConfig{{Name: "web", Addresses: []string{"api.example.net"}}}
	ctrl, _, now, ctx := testHarness(t, func(c *config.Config) { *c = cfg })
	// The harness DNS has valid addresses; force a DNS manager that fails.
	bad := &fakeDNS{err: errors.New("resolver timeout")}
	dm := dns.NewManager(dns.Config{RefreshInterval: time.Minute, QueryTimeout: time.Second, RespectTTL: true}, bad, func() time.Time { return *now }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	dm.SetNames([]string{"api.example.net", "protected.example.net"})
	dm.RefreshAll(ctx)
	ctrl.dns = dm
	if err := ctrl.applyLocked(ctx, false); err != nil {
		t.Fatal(err)
	}
	iv := ctrl.Internet(*now)
	if iv.Enabled && (iv.Effective || !iv.Blocked || !strings.Contains(iv.BlockedReason, "protected.example.net")) {
		t.Fatalf("unresolved protected DNS must block generic internet: %+v", iv)
	}
	if strings.Contains(iv.BlockedReason, "api.example.net") {
		t.Fatalf("unresolved target name must not appear in block reason: %+v", iv)
	}
	if _, err := ctrl.Unlock(ctx, "web", nil, "test"); !errors.Is(err, ErrNoResolved) {
		t.Fatalf("unlock unresolved target err=%v, want ErrNoResolved", err)
	}
	// A dead DNS after previous success retains addresses only until TTL expiry.
	bad.err = nil
	bad.addrs = map[string][]netip.Addr{
		"api.example.net":       {netip.MustParseAddr("192.0.2.77")},
		"protected.example.net": {netip.MustParseAddr("192.0.2.88")},
	}
	dm.RefreshAll(ctx)
	if !ctrl.Internet(*now).Effective {
		t.Fatalf("internet should recover after DNS resolves: %+v", ctrl.Internet(*now))
	}
	bad.err = errors.New("down")
	dm.RefreshAll(ctx)
	*now = now.Add(6 * time.Minute) // beyond 5m TTL from the successful query
	if iv := ctrl.Internet(*now); iv.Effective || !iv.Blocked {
		t.Fatalf("stale DNS must withhold internet after TTL: %+v", iv)
	}
}

func cloneReloadConfig(cfg config.Config) config.Config {
	out := cfg
	out.Server.ManagementPorts = append([]int(nil), cfg.Server.ManagementPorts...)
	out.Network.ProtectedNetworks = append([]string(nil), cfg.Network.ProtectedNetworks...)
	out.Network.AllowedNetworks = append([]string(nil), cfg.Network.AllowedNetworks...)
	out.DNS.Resolvers = append([]string(nil), cfg.DNS.Resolvers...)
	out.Targets = make([]config.TargetConfig, len(cfg.Targets))
	for i, t := range cfg.Targets {
		out.Targets[i] = t
		out.Targets[i].Addresses = append([]string(nil), t.Addresses...)
		out.Targets[i].Ports = append([]string(nil), t.Ports...)
	}
	return out
}

func TestReloadAppliesConfigAndPreservesUnchangedGrants(t *testing.T) {
	ctrl, fw, now, ctx := testHarness(t, StaticTargetConfig)
	if _, err := ctrl.Unlock(ctx, "api", nil, "test"); err != nil {
		t.Fatal(err)
	}
	newCfg := cloneReloadConfig(ctrl.cfg)
	newCfg.Targets = append(newCfg.Targets, config.TargetConfig{Name: "web", Addresses: []string{"192.0.2.60/32"}})
	newCfg.Access.DefaultDuration = config.Duration{Duration: 6 * time.Hour}
	newCfg.Network.ProtectedNetworks = append(newCfg.Network.ProtectedNetworks, "203.0.113.0/24")
	res, err := ctrl.Reload(ctx, newCfg, "test")
	if err != nil {
		t.Fatal(err)
	}
	if res.Targets != 2 || res.Hostnames != 0 || res.DefaultDuration != config.FormatDuration(6*time.Hour) {
		t.Fatalf("reload result = %+v", res)
	}
	if got, err := ctrl.Target("api", *now); err != nil || got.Locked {
		t.Fatalf("unchanged target lost grant: %+v err=%v", got, err)
	}
	if got, err := ctrl.Target("web", *now); err != nil || !got.Locked {
		t.Fatalf("new target = %+v err=%v", got, err)
	}
	script := fw.last()
	if !strings.Contains(script, "203.0.113.0/24") || !strings.Contains(script, "g0_s_v4") {
		t.Fatalf("reloaded policy missing new protected network or preserved grant:\n%s", script)
	}
	if got := ctrl.Status(ctx, *now).DefaultAccess; got != config.FormatDuration(6*time.Hour) {
		t.Fatalf("default duration = %q", got)
	}
	found := false
	for _, e := range ctrl.Events(20) {
		if e.Type == "config_reload" && e.Actor == "test" {
			found = true
		}
	}
	if !found {
		t.Fatal("config_reload audit event missing")
	}
}

func TestReloadChangedTargetRevokesGrant(t *testing.T) {
	ctrl, fw, now, ctx := testHarness(t, StaticTargetConfig)
	if _, err := ctrl.Unlock(ctx, "api", nil, "test"); err != nil {
		t.Fatal(err)
	}
	newCfg := cloneReloadConfig(ctrl.cfg)
	newCfg.Targets[0].Ports = []string{"8443/tcp"}
	if _, err := ctrl.Reload(ctx, newCfg, "test"); err != nil {
		t.Fatal(err)
	}
	if got, _ := ctrl.Target("api", *now); !got.Locked {
		t.Fatalf("changed target kept grant: %+v", got)
	}
	if strings.Contains(fw.last(), "g0_s_v4") {
		t.Fatal("changed target still rendered grant")
	}
	found := false
	for _, e := range ctrl.Events(20) {
		if e.Type == "config_reload" && strings.Contains(e.Message, "1 grant(s) revoked") {
			found = true
		}
	}
	if !found {
		t.Fatal("revoked grant not reported in audit event")
	}
}

func TestReloadRestartRequiredAndWorkloadRejection(t *testing.T) {
	ctrl, _, _, ctx := testHarness(t, StaticTargetConfig)
	cases := []struct {
		name string
		edit func(*config.Config)
		want string
	}{
		{"listen", func(c *config.Config) { c.Server.Listen = "127.0.0.1:9999" }, "server.listen"},
		{"token", func(c *config.Config) { c.Auth.TokenFile = "/tmp/other-token" }, "auth.token_file"},
		{"session", func(c *config.Config) { c.Auth.SessionDuration = config.Duration{Duration: time.Hour} }, "auth.session_duration"},
		{"session-file", func(c *config.Config) { c.Auth.SessionFile = "/tmp/sessions.json" }, "auth.session_file"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := cloneReloadConfig(ctrl.cfg)
			tc.edit(&cfg)
			_, err := ctrl.Reload(ctx, cfg, "test")
			if !errors.Is(err, ErrRestartRequired) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want restart_required containing %q", err, tc.want)
			}
		})
	}
	badWorkload := cloneReloadConfig(ctrl.cfg)
	badWorkload.Workload.Unit = "missing.service"
	if _, err := ctrl.Reload(ctx, badWorkload, "test"); !errors.Is(err, ErrNotReady) {
		t.Fatalf("missing workload unit err = %v, want ErrNotReady", err)
	}
	if ctrl.cfg.Workload.Unit != "workload.service" {
		t.Fatalf("failed reload changed config: %+v", ctrl.cfg.Workload)
	}
}

func TestReloadRollsBackOnApplyFailure(t *testing.T) {
	ctrl, fw, now, ctx := testHarness(t, StaticTargetConfig)
	if _, err := ctrl.Unlock(ctx, "api", nil, "test"); err != nil {
		t.Fatal(err)
	}
	oldTargets := len(ctrl.cfg.Targets)
	newCfg := cloneReloadConfig(ctrl.cfg)
	newCfg.Targets = append(newCfg.Targets, config.TargetConfig{Name: "web", Addresses: []string{"192.0.2.60/32"}})
	newCfg.Access.DefaultDuration = config.Duration{Duration: 6 * time.Hour}
	fw.fail = errors.New("boom")
	if _, err := ctrl.Reload(ctx, newCfg, "test"); err == nil {
		t.Fatal("reload should fail when firewall apply fails")
	}
	if len(ctrl.cfg.Targets) != oldTargets || ctrl.cfg.Access.DefaultDuration.Duration != 24*time.Hour {
		t.Fatalf("failed reload did not restore config: %+v", ctrl.cfg)
	}
	if _, err := ctrl.Target("web", *now); !errors.Is(err, ErrUnknownTarget) {
		t.Fatalf("failed reload kept new target: %v", err)
	}
	if got, err := ctrl.Target("api", *now); err != nil || got.Locked {
		t.Fatalf("failed reload lost grant: %+v err=%v", got, err)
	}
	fw.fail = nil
	ctrl.health(ctx)
	if !ctrl.Ready() {
		t.Fatalf("health did not recover after rollback failure: %s", ctrl.readyReason)
	}
}

func TestReloadInternetDefaultSemantics(t *testing.T) {
	ctrl, _, now, ctx := testHarness(t, StaticTargetConfig)
	if _, err := ctrl.SetInternet(ctx, false, "test"); err != nil {
		t.Fatal(err)
	}
	same := cloneReloadConfig(ctrl.cfg)
	same.Network.InternetEnabled = true // unchanged default; preserve current off switch
	if _, err := ctrl.Reload(ctx, same, "test"); err != nil {
		t.Fatal(err)
	}
	if iv := ctrl.Internet(*now); iv.Enabled {
		t.Fatalf("reload changed current Internet switch without default change: %+v", iv)
	}
	if _, err := ctrl.SetInternet(ctx, true, "test"); err != nil {
		t.Fatal(err)
	}
	changed := cloneReloadConfig(ctrl.cfg)
	changed.Network.InternetEnabled = false
	if _, err := ctrl.Reload(ctx, changed, "test"); err != nil {
		t.Fatal(err)
	}
	if iv := ctrl.Internet(*now); iv.Enabled || iv.Default {
		t.Fatalf("changed internet default was not adopted: %+v", iv)
	}
}

func TestUnlockUnknownAndExplicitDurationPrecedence(t *testing.T) {
	ctrl, fw, now, ctx := testHarness(t, StaticTargetConfig)
	if _, err := ctrl.Unlock(ctx, "nope", nil, "test"); !errors.Is(err, ErrUnknownTarget) {
		t.Fatalf("want unknown target, got %v", err)
	}
	// explicit duration overrides global default and is not capped by it
	tv, err := ctrl.Unlock(ctx, "api", durationPtr(72*time.Hour), "test")
	if err != nil {
		t.Fatal(err)
	}
	if tv.RemainingSeconds != int64(72*time.Hour/time.Second) {
		t.Fatalf("remaining=%d", tv.RemainingSeconds)
	}
	if !strings.Contains(fw.last(), "timeout 259200s") {
		t.Fatalf("script missing 72h timeout")
	}
	if _, err := ctrl.Unlock(ctx, "api", durationPtr(-time.Second), "test"); err == nil {
		t.Fatal("negative duration accepted")
	}
	_ = now
}
