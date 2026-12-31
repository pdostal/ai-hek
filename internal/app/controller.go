package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pdostal/ai-hek/internal/access"
	"github.com/pdostal/ai-hek/internal/audit"
	"github.com/pdostal/ai-hek/internal/config"
	"github.com/pdostal/ai-hek/internal/dns"
	"github.com/pdostal/ai-hek/internal/firewall"
	"github.com/pdostal/ai-hek/internal/workload"
)

var (
	ErrUnknownTarget   = errors.New("unknown target")
	ErrNoResolved      = errors.New("target has no resolved addresses")
	ErrNotReady        = errors.New("enforcement is not ready")
	ErrInvalidConfig   = errors.New("invalid configuration")
	ErrRestartRequired = errors.New("configuration change requires restart")
	DefaultMarkerPath  = "/run/ai-hek/ready"
)

// Options wires the controller to its dependencies.
type Options struct {
	Config      config.Config
	Catalog     *access.Catalog
	DNS         *dns.Manager
	Firewall    firewall.Backend
	Resolver    workload.Resolver
	Log         *slog.Logger
	Now         func() time.Time
	LocalAddrs  func() ([]netip.Addr, error)
	AuditEvents int
	MarkerPath  string

	DNSQuerierFactory func(config.DNSConfig) (dns.Querier, error)
}

// Controller owns runtime state and serialises all firewall mutations.
type Controller struct {
	mu       sync.Mutex
	cfg      config.Config
	catalog  *access.Catalog
	dns      *dns.Manager
	fw       firewall.Backend
	resolver workload.Resolver
	log      *slog.Logger
	now      func() time.Time
	local    func() ([]netip.Addr, error)
	audit    *audit.Log
	marker   string
	newDNS   func(config.DNSConfig) (dns.Querier, error)

	grants    map[string]time.Time
	internet  bool
	mgmtPorts []uint16

	info         workload.Info
	infoValid    bool
	applied      bool
	lastApplied  time.Time
	lastApplyErr string
	ready        bool
	readyReason  string

	triggerCh chan struct{}
}

// NewController builds a controller in its startup state: no grants, internet
// set to the configured default.
func NewController(o Options) (*Controller, error) {
	if o.Catalog == nil {
		cat, err := access.NewCatalog(o.Config)
		if err != nil {
			return nil, err
		}
		o.Catalog = cat
	}
	if o.Firewall == nil {
		o.Firewall = &firewall.Nft{}
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.DNS == nil {
		o.DNS = dns.NewManager(dns.Config{RefreshInterval: o.Config.DNS.RefreshInterval.Duration, QueryTimeout: o.Config.DNS.QueryTimeout.Duration, RespectTTL: o.Config.DNS.RespectTTL}, nil, o.Now, o.Log)
		o.DNS.SetNames(o.Catalog.Hostnames())
	}
	if o.LocalAddrs == nil {
		o.LocalAddrs = localInterfaceAddrs
	}
	if o.MarkerPath == "" {
		o.MarkerPath = DefaultMarkerPath
	}
	newDNS := o.DNSQuerierFactory
	if newDNS == nil {
		newDNS = func(dc config.DNSConfig) (dns.Querier, error) {
			client, err := dns.NewClient(dc.Resolvers, dc.QueryTimeout.Duration)
			if err != nil {
				return nil, err
			}
			return client, nil
		}
	}
	ports := []uint16{o.Config.ListenPort()}
	for _, p := range o.Config.Server.ManagementPorts {
		if p > 0 && p <= 65535 {
			ports = append(ports, uint16(p))
		}
	}
	return &Controller{
		cfg: o.Config, catalog: o.Catalog, dns: o.DNS, fw: o.Firewall, resolver: o.Resolver,
		log: o.Log, now: o.Now, local: o.LocalAddrs, audit: audit.New(o.AuditEvents), newDNS: newDNS,
		grants: map[string]time.Time{}, internet: o.Config.Network.InternetEnabled,
		mgmtPorts: dedupeU16(ports), triggerCh: make(chan struct{}, 1), marker: o.MarkerPath,
	}, nil
}

func localInterfaceAddrs() ([]netip.Addr, error) {
	ifaces, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, a := range ifaces {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if !seen[addr] {
			seen[addr] = true
			out = append(out, addr)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out, nil
}

func dedupeU16(in []uint16) []uint16 {
	seen := map[uint16]bool{}
	var out []uint16
	for _, v := range in {
		if v != 0 && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// Start performs the initial DNS refresh and reconcile, then starts the DNS
// refresh loop and the controller loop. A startup error is reported via status
// and retried; it is not fatal to the HTTP server.
func (c *Controller) Start(ctx context.Context) error {
	c.mu.Lock()
	c.audit.Add(audit.Event{Type: "startup", Message: "ai-hek starting", Actor: "system"})
	c.mu.Unlock()
	c.log.Info("ai-hek starting", "listen", c.cfg.Server.Listen, "firewall_backend", c.cfg.Firewall.Backend)
	if c.dns != nil {
		c.dns.RefreshAll(ctx)
	}
	c.mu.Lock()
	err := c.applyLocked(ctx, false)
	c.mu.Unlock()
	if err != nil {
		c.log.Error("initial firewall apply failed", "error", err)
	}
	if c.dns != nil {
		go c.dns.Run(ctx, func() { c.trigger() })
	}
	go c.run(ctx)
	return err
}

func (c *Controller) trigger() {
	select {
	case c.triggerCh <- struct{}{}:
	default:
	}
}

func (c *Controller) run(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	ticks := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.triggerCh:
			c.mu.Lock()
			err := c.applyLocked(ctx, false)
			c.mu.Unlock()
			if err != nil {
				c.log.Error("firewall reconcile failed", "error", err)
			}
		case <-ticker.C:
			ticks++
			if c.expireGrants() {
				c.trigger()
			}
			if ticks%10 == 0 || !c.Ready() {
				c.health(ctx)
			}
		}
	}
}

func (c *Controller) expireGrants() bool {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	changed := false
	for id, exp := range c.grants {
		if !exp.After(now) {
			delete(c.grants, id)
			c.audit.Add(audit.Event{Type: "expiry", Severity: "info", Target: id, Message: "temporary access expired", Actor: "system"})
			c.log.Info("temporary access expired", "target", id)
			changed = true
		}
	}
	return changed
}

func (c *Controller) health(ctx context.Context) {
	c.mu.Lock()
	defer c.mu.Unlock()
	info, err := c.resolver.Resolve()
	if err != nil {
		c.infoValid = false
		c.ready = false
		c.readyReason = err.Error()
		c.removeMarker()
		return
	}
	c.info, c.infoValid = info, true
	tableOK, verr := c.fw.Verify(ctx)
	if verr != nil || !tableOK || c.lastApplyErr != "" || !c.applied {
		if aerr := c.applyLocked(ctx, false); aerr != nil {
			c.log.Error("firewall reconcile retry failed", "error", aerr)
		}
		return
	}
	c.ready = info.UnitExists
	if info.UnitExists {
		c.readyReason = ""
	} else {
		c.readyReason = "workload unit is not inside the anchor slice"
	}
}

// Ready reports the last known readiness state.
func (c *Controller) Ready() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ready
}

func splitPrefixes(in []netip.Prefix) (v4, v6 []netip.Prefix) {
	for _, p := range in {
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else if !p.Addr().Is4In6() {
			v6 = append(v6, p)
		}
	}
	return v4, v6
}

func timedFromAddrs(addrs []dns.AddrTTL) (v4, v6 []firewall.TimedPrefix) {
	for _, a := range addrs {
		p := netip.PrefixFrom(a.Addr.Unmap(), a.Addr.Unmap().BitLen())
		tp := firewall.TimedPrefix{Prefix: p, ValidUntil: a.ValidUntil}
		if a.Addr.Is4() {
			v4 = append(v4, tp)
		} else {
			v6 = append(v6, tp)
		}
	}
	return v4, v6
}

// internetDecisionLocked computes whether generic internet is effective and
// when its kernel permit must expire. Unresolved protected-network names
// withhold internet because generic access cannot exclude them yet; an
// unresolved target only disables that target. Resolved names of both kinds
// cap the permit lifetime so a dead daemon fails closed.
func (c *Controller) internetDecisionLocked(now time.Time) (effective bool, permitUntil time.Time, reason string) {
	if !c.internet {
		return false, time.Time{}, ""
	}
	var missing []string
	var minValidity time.Time
	consider := func(name string, required bool) {
		v4, v6 := c.dns.ValidAddrs(name, now)
		if len(v4)+len(v6) == 0 {
			if required {
				missing = append(missing, name)
			}
			return
		}
		for _, a := range append(append([]dns.AddrTTL(nil), v4...), v6...) {
			if minValidity.IsZero() || a.ValidUntil.Before(minValidity) {
				minValidity = a.ValidUntil
			}
		}
	}
	for _, n := range c.catalog.Protected.Hostnames {
		consider(n, true)
	}
	for _, t := range c.catalog.Targets {
		for _, n := range t.Hostnames {
			consider(n, false)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return false, time.Time{}, "DNS not resolved for reserved name(s): " + strings.Join(dedupeStrings(missing), ", ")
	}
	if minValidity.IsZero() {
		return true, time.Time{}, ""
	}
	remaining := minValidity.Sub(now)
	margin := remaining / 4
	if margin > 5*time.Second {
		margin = 5 * time.Second
	}
	if margin < time.Second {
		margin = time.Second
	}
	permit := minValidity.Add(-margin)
	if !permit.After(now) {
		return false, time.Time{}, "DNS validity for reserved names expires too soon"
	}
	return true, permit, ""
}

func (c *Controller) buildPolicyLocked(now time.Time, info workload.Info) (firewall.Policy, string) {
	p := firewall.Policy{
		Now: now, CgroupPath: info.AnchorPath, CgroupLevel: info.Level,
		AllowDNS: c.cfg.Network.AllowDNS, AllowICMP: c.cfg.Network.AllowICMP,
		MgmtPorts: c.mgmtPorts,
	}
	if local, err := c.local(); err == nil {
		for _, a := range local {
			a = a.Unmap()
			if a.Is4() {
				p.LocalV4 = append(p.LocalV4, a)
			} else {
				p.LocalV6 = append(p.LocalV6, a)
			}
		}
	}
	p.Protected4, p.Protected6 = splitPrefixes(c.catalog.Protected.Prefixes)
	p.Allowed4, p.Allowed6 = splitPrefixes(c.catalog.Allowed.Prefixes)

	for _, name := range c.catalog.Protected.Hostnames {
		v4, v6 := c.dns.ValidAddrs(name, now)
		a4, a6 := timedFromAddrs(append(append([]dns.AddrTTL(nil), v4...), v6...))
		p.ProtectedDyn4, p.ProtectedDyn6 = append(p.ProtectedDyn4, a4...), append(p.ProtectedDyn6, a6...)
	}
	for _, name := range c.catalog.Allowed.Hostnames {
		v4, v6 := c.dns.ValidAddrs(name, now)
		a4, a6 := timedFromAddrs(append(append([]dns.AddrTTL(nil), v4...), v6...))
		p.AllowedDyn4, p.AllowedDyn6 = append(p.AllowedDyn4, a4...), append(p.AllowedDyn6, a6...)
	}

	for _, t := range c.catalog.Targets {
		tr := firewall.TargetRules{Ports: t.Ports}
		tr.Static4, _ = splitPrefixes(t.Static4)
		_, tr.Static6 = splitPrefixes(t.Static6)
		for _, name := range t.Hostnames {
			v4, v6 := c.dns.ValidAddrs(name, now)
			a4, a6 := timedFromAddrs(append(append([]dns.AddrTTL(nil), v4...), v6...))
			tr.Dyn4, tr.Dyn6 = append(tr.Dyn4, a4...), append(tr.Dyn6, a6...)
		}
		if exp, ok := c.grants[t.ID]; ok && exp.After(now) {
			tr.Active, tr.Expires = true, exp
		}
		p.Targets = append(p.Targets, tr)
	}

	if c.internet {
		eff, permit, _ := c.internetDecisionLocked(now)
		p.Internet, p.InternetPermit = eff, permit
	}
	return p, ""
}

func (c *Controller) removeMarker() {
	_ = os.Remove(c.marker)
}

func (c *Controller) writeMarker(now time.Time) error {
	if err := os.MkdirAll(filepath.Dir(c.marker), 0o755); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.tmp.%d", c.marker, os.Getpid())
	if err := os.WriteFile(tmp, []byte(now.UTC().Format(time.RFC3339)+"\n"), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, c.marker); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (c *Controller) applyLocked(ctx context.Context, requireUnit bool) error {
	fail := func(err error) error {
		c.removeMarker()
		c.lastApplyErr = err.Error()
		c.ready = false
		c.readyReason = err.Error()
		return err
	}
	info, err := c.resolver.Resolve()
	if err != nil {
		return fail(fmt.Errorf("%w: %v", ErrNotReady, err))
	}
	c.info, c.infoValid = info, true
	if requireUnit && !info.UnitExists {
		return fail(fmt.Errorf("%w: workload unit %s is not inside %s", ErrNotReady, c.resolver.Unit, info.AnchorPath))
	}
	now := c.now()
	policy, _ := c.buildPolicyLocked(now, info)
	script, err := firewall.Render(policy)
	if err != nil {
		return fail(err)
	}
	if err := c.fw.Apply(ctx, script); err != nil {
		return fail(err)
	}
	ok, err := c.fw.Verify(ctx)
	if err != nil {
		return fail(err)
	}
	if !ok {
		return fail(fmt.Errorf("firewall readback failed after apply"))
	}
	if err := c.writeMarker(now); err != nil {
		return fail(fmt.Errorf("write readiness marker: %w", err))
	}
	c.applied = true
	c.lastApplied = now
	c.lastApplyErr = ""
	c.ready = info.UnitExists
	if info.UnitExists {
		c.readyReason = ""
	} else {
		c.readyReason = "workload unit is not inside the anchor slice"
	}
	return nil
}

// Reload validates and applies a new configuration while preserving runtime
// state where safe. Any kernel apply failure rolls back to the previous state.
func (c *Controller) Reload(ctx context.Context, newCfg config.Config, actor string) (ReloadResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	var restart []string
	if newCfg.Server.Listen != c.cfg.Server.Listen {
		restart = append(restart, "server.listen")
	}
	if newCfg.Auth.TokenFile != c.cfg.Auth.TokenFile {
		restart = append(restart, "auth.token_file")
	}
	if newCfg.Auth.SessionDuration != c.cfg.Auth.SessionDuration {
		restart = append(restart, "auth.session_duration")
	}
	if newCfg.Auth.SessionFile != c.cfg.Auth.SessionFile {
		restart = append(restart, "auth.session_file")
	}
	if len(restart) > 0 {
		return ReloadResult{}, fmt.Errorf("%w: %s", ErrRestartRequired, strings.Join(restart, ", "))
	}

	newCatalog, err := access.NewCatalog(newCfg)
	if err != nil {
		return ReloadResult{}, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	newResolver := c.resolver
	newResolver.Scope = newCfg.Workload.Scope
	newResolver.User = newCfg.Workload.User
	newResolver.Slice = newCfg.Workload.Slice
	newResolver.Unit = newCfg.Workload.Unit
	workloadChanged := newCfg.Workload != c.cfg.Workload
	info, err := newResolver.Resolve()
	if err != nil {
		return ReloadResult{}, fmt.Errorf("%w: workload resolution failed: %v", ErrNotReady, err)
	}
	if workloadChanged && !info.UnitExists {
		return ReloadResult{}, fmt.Errorf("%w: workload unit %s is not inside %s", ErrNotReady, newCfg.Workload.Unit, info.AnchorPath)
	}

	oldCfg, oldCatalog, oldResolver := c.cfg, c.catalog, c.resolver
	oldMgmt, oldInternet := c.mgmtPorts, c.internet
	oldGrants := make(map[string]time.Time, len(c.grants))
	for id, exp := range c.grants {
		oldGrants[id] = exp
	}
	oldDNSNames := c.catalog.Hostnames()
	var oldDNSCfg dns.Config
	var oldDNSQ dns.Querier
	if c.dns != nil {
		oldDNSCfg, oldDNSQ = c.dns.Settings()
	}
	newDNSCfg := dns.Config{
		RefreshInterval: newCfg.DNS.RefreshInterval.Duration,
		QueryTimeout:    newCfg.DNS.QueryTimeout.Duration,
		RespectTTL:      newCfg.DNS.RespectTTL,
	}
	querierChanged := newCfg.DNS.QueryTimeout != c.cfg.DNS.QueryTimeout || !slices.Equal(newCfg.DNS.Resolvers, c.cfg.DNS.Resolvers)
	dnsChanged := querierChanged || newCfg.DNS.RefreshInterval != c.cfg.DNS.RefreshInterval || newCfg.DNS.RespectTTL != c.cfg.DNS.RespectTTL
	newNames := newCatalog.Hostnames()
	if c.dns != nil {
		newQ := oldDNSQ
		if querierChanged {
			newQ = nil
			if c.newDNS != nil {
				q, qerr := c.newDNS(newCfg.DNS)
				if qerr != nil {
					if len(newNames) > 0 {
						return ReloadResult{}, fmt.Errorf("%w: DNS resolver: %v", ErrInvalidConfig, qerr)
					}
				} else {
					newQ = q
				}
			}
		}
		c.dns.Reconfigure(newDNSCfg, newQ)
		c.dns.SetNames(newNames)
		if dnsChanged || !slices.Equal(newNames, oldDNSNames) {
			c.dns.RefreshAll(ctx)
		}
	}

	now := c.now()
	newGrants := make(map[string]time.Time)
	revoked := 0
	for id, exp := range c.grants {
		if !exp.After(now) {
			continue
		}
		oldT, oldOK := oldCatalog.ByID[id]
		newT, newOK := newCatalog.ByID[id]
		if oldOK && newOK && sameTargetNetwork(*oldT, *newT) {
			newGrants[id] = exp
		} else {
			revoked++
		}
	}
	newInternet := c.internet
	if newCfg.Network.InternetEnabled != c.cfg.Network.InternetEnabled {
		newInternet = newCfg.Network.InternetEnabled
	}
	ports := []uint16{newCfg.ListenPort()}
	for _, p := range newCfg.Server.ManagementPorts {
		if p > 0 && p <= 65535 {
			ports = append(ports, uint16(p))
		}
	}
	c.cfg = newCfg
	c.catalog = newCatalog
	c.resolver = newResolver
	c.mgmtPorts = dedupeU16(ports)
	c.internet = newInternet
	c.grants = newGrants
	if err := c.applyLocked(ctx, false); err != nil {
		c.cfg, c.catalog, c.resolver = oldCfg, oldCatalog, oldResolver
		c.mgmtPorts, c.internet, c.grants = oldMgmt, oldInternet, oldGrants
		if c.dns != nil {
			c.dns.Reconfigure(oldDNSCfg, oldDNSQ)
			c.dns.SetNames(oldDNSNames)
		}
		rbCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		rerr := c.applyLocked(rbCtx, false)
		cancel()
		if rerr != nil {
			c.log.Error("configuration reload rollback apply failed", "error", rerr)
		}
		return ReloadResult{}, err
	}
	res := ReloadResult{
		Targets:         len(newCatalog.Targets),
		Hostnames:       len(newNames),
		DefaultDuration: config.FormatDuration(newCatalog.GlobalDefault),
	}
	msg := fmt.Sprintf("configuration reloaded: %d targets, %d hostnames, default duration %s", res.Targets, res.Hostnames, res.DefaultDuration)
	if revoked > 0 {
		msg += fmt.Sprintf("; %d grant(s) revoked", revoked)
	}
	c.audit.Add(audit.Event{Type: "config_reload", Actor: actor, Message: msg})
	c.log.Info("configuration reloaded", "targets", res.Targets, "hostnames", res.Hostnames, "revoked_grants", revoked, "actor", actor)
	return res, nil
}

func sameTargetNetwork(a, b access.Target) bool {
	samePrefixes := func(x, y []netip.Prefix) bool {
		if len(x) != len(y) {
			return false
		}
		seen := make(map[netip.Prefix]int, len(x))
		for _, p := range x {
			seen[p]++
		}
		for _, p := range y {
			if seen[p] == 0 {
				return false
			}
			seen[p]--
		}
		return true
	}
	return samePrefixes(a.Static4, b.Static4) && samePrefixes(a.Static6, b.Static6) &&
		slices.Equal(sortedCopy(a.Hostnames), sortedCopy(b.Hostnames)) &&
		slices.Equal(sortedPorts(a.Ports), sortedPorts(b.Ports))
}

func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

func sortedPorts(in []config.Port) []config.Port {
	out := append([]config.Port(nil), in...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Proto != out[j].Proto {
			return out[i].Proto < out[j].Proto
		}
		return out[i].Port < out[j].Port
	})
	return out
}

// RecordReloadFailure records a rejected configuration reload.
func (c *Controller) RecordReloadFailure(actor, reason string) {
	c.audit.Add(audit.Event{Type: "config_reload_failed", Severity: "warn", Actor: actor, Message: reason})
	c.log.Warn("configuration reload failed", "actor", actor, "error", reason)
}

// Shutdown atomically leaves a baseline-only, internet-off table.
func (c *Controller) Shutdown(ctx context.Context) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.grants = map[string]time.Time{}
	c.internet = false
	if err := c.applyLocked(ctx, false); err != nil {
		c.log.Error("shutdown baseline apply failed", "error", err)
	}
	c.removeMarker()
	c.audit.Add(audit.Event{Type: "shutdown", Message: "ai-hek stopped; internet disabled and grants cleared", Actor: "system"})
	c.log.Info("ai-hek stopping", "grants_cleared", true, "internet", false)
}

func (c *Controller) targetViewLocked(t access.Target, now time.Time) TargetView {
	tv := TargetView{
		ID: t.ID, Name: t.Name, Description: t.Description,
		Locked: true, DefaultDuration: config.FormatDuration(c.grantDefault(t)),
		Ports: []string{}, Addresses: append([]string(nil), t.Hostnames...), ResolvedIPs: []string{}, DNS: []dns.Snapshot{},
	}
	for _, p := range t.Static4 {
		tv.Addresses = append(tv.Addresses, p.String())
		tv.ResolvedIPs = append(tv.ResolvedIPs, p.String())
	}
	for _, p := range t.Static6 {
		tv.Addresses = append(tv.Addresses, p.String())
		tv.ResolvedIPs = append(tv.ResolvedIPs, p.String())
	}
	for _, p := range t.Ports {
		tv.Ports = append(tv.Ports, p.String())
	}
	for _, name := range t.Hostnames {
		v4, v6 := c.dns.ValidAddrs(name, now)
		for _, a := range append(v4, v6...) {
			tv.ResolvedIPs = append(tv.ResolvedIPs, a.Addr.String())
		}
		for _, snap := range c.dns.Snapshot(now) {
			if snap.Name == name {
				tv.DNS = append(tv.DNS, snap)
			}
		}
	}
	tv.ResolvedIPs = dedupeStrings(tv.ResolvedIPs)
	if exp, ok := c.grants[t.ID]; ok && exp.After(now) {
		tv.Locked = false
		e := exp.UTC()
		tv.GrantExpiresAt = &e
		rem := exp.Sub(now)
		tv.RemainingSeconds = int64((rem + time.Second - 1) / time.Second)
		tv.Remaining = config.FormatDuration(rem.Truncate(time.Second))
	}
	return tv
}

func (c *Controller) grantDefault(t access.Target) time.Duration {
	if t.DefaultDuration > 0 {
		return t.DefaultDuration
	}
	return c.catalog.GlobalDefault
}

// Targets returns all configured targets with live grant state.
func (c *Controller) Targets(now time.Time) []TargetView {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]TargetView, 0, len(c.catalog.Targets))
	for _, t := range c.catalog.Targets {
		out = append(out, c.targetViewLocked(t, now))
	}
	return out
}

// Target returns one target or ErrUnknownTarget.
func (c *Controller) Target(id string, now time.Time) (TargetView, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	t, ok := c.catalog.ByID[id]
	if !ok {
		return TargetView{}, fmt.Errorf("%w: %s", ErrUnknownTarget, id)
	}
	return c.targetViewLocked(*t, now), nil
}

func (c *Controller) hasResolvedLocked(t access.Target, now time.Time) bool {
	if len(t.Static4)+len(t.Static6) > 0 {
		return true
	}
	for _, name := range t.Hostnames {
		v4, v6 := c.dns.ValidAddrs(name, now)
		if len(v4)+len(v6) > 0 {
			return true
		}
	}
	return false
}

// Unlock grants temporary access to a target. The grant is committed only
// after the kernel accepted and read back the new policy.
func (c *Controller) Unlock(ctx context.Context, id string, explicit *time.Duration, actor string) (TargetView, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	t, ok := c.catalog.ByID[id]
	if !ok {
		return TargetView{}, fmt.Errorf("%w: %s", ErrUnknownTarget, id)
	}
	dur, err := c.catalog.DurationFor(id, explicit)
	if err != nil {
		return TargetView{}, err
	}
	now := c.now()
	if !c.hasResolvedLocked(*t, now) {
		return TargetView{}, fmt.Errorf("%w: %s", ErrNoResolved, id)
	}
	old, had := c.grants[id]
	oldInternet := c.internet
	c.grants[id] = now.Add(dur)
	if err := c.applyLocked(ctx, true); err != nil {
		if had {
			c.grants[id] = old
		} else {
			delete(c.grants, id)
		}
		c.internet = oldInternet
		c.log.Error("unlock failed", "target", id, "error", err)
		return TargetView{}, err
	}
	exp := c.grants[id]
	c.audit.Add(audit.Event{Type: "unlock", Target: id, Duration: config.FormatDuration(dur), Actor: actor, Message: "target unlocked until " + exp.UTC().Format(time.RFC3339)})
	c.log.Info("target unlocked", "target", id, "duration", config.FormatDuration(dur), "expires_at", exp.UTC().Format(time.RFC3339), "actor", actor)
	return c.targetViewLocked(*t, now), nil
}

// Lock revokes one target's grant.
func (c *Controller) Lock(ctx context.Context, id string, actor string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.catalog.ByID[id]; !ok {
		return fmt.Errorf("%w: %s", ErrUnknownTarget, id)
	}
	old, had := c.grants[id]
	oldInternet := c.internet
	delete(c.grants, id)
	if err := c.applyLocked(ctx, true); err != nil {
		if had {
			c.grants[id] = old
		}
		c.internet = oldInternet
		c.log.Error("lock failed", "target", id, "error", err)
		return err
	}
	c.audit.Add(audit.Event{Type: "lock", Target: id, Actor: actor, Message: "target locked"})
	c.log.Info("target locked", "target", id, "actor", actor)
	return nil
}

// Lockdown revokes every target grant and leaves the internet switch unchanged.
func (c *Controller) Lockdown(ctx context.Context, actor string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	old := c.grants
	c.grants = map[string]time.Time{}
	if err := c.applyLocked(ctx, true); err != nil {
		c.grants = old
		c.log.Error("lockdown failed", "error", err)
		return err
	}
	c.audit.Add(audit.Event{Type: "lockdown", Target: "*", Actor: actor, Message: "all target grants revoked"})
	c.log.Warn("lockdown: all target grants revoked", "actor", actor)
	return nil
}

// SetInternet flips the global internet switch, leaving target grants alone.
func (c *Controller) SetInternet(ctx context.Context, enabled bool, actor string) (InternetView, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	old := c.internet
	c.internet = enabled
	if err := c.applyLocked(ctx, true); err != nil {
		c.internet = old
		c.log.Error("internet switch failed", "enabled", enabled, "error", err)
		return InternetView{}, err
	}
	c.audit.Add(audit.Event{Type: "internet", Actor: actor, Message: map[bool]string{true: "Internet enabled", false: "Internet disabled"}[enabled]})
	c.log.Info("internet switch changed", "enabled", enabled, "actor", actor)
	return c.buildPolicyInternetLocked(c.now()), nil
}

func (c *Controller) buildPolicyInternetLocked(now time.Time) InternetView {
	iv := InternetView{Enabled: c.internet, Default: c.cfg.Network.InternetEnabled}
	if !c.internet {
		return iv
	}
	eff, _, reason := c.internetDecisionLocked(now)
	iv.Effective = eff
	iv.Blocked = !eff
	iv.BlockedReason = reason
	return iv
}

// Internet returns the current internet switch state and its effective state.
func (c *Controller) Internet(now time.Time) InternetView {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buildPolicyInternetLocked(now)
}

// Events returns recent audit events.
func (c *Controller) Events(limit int) []audit.Event {
	return c.audit.List(limit)
}

// RecordAuthFailure writes an audit event and log for a failed authentication.
func (c *Controller) RecordAuthFailure(remote, reason string) {
	c.audit.Add(audit.Event{Type: "auth_failure", Severity: "warn", Actor: remote, Message: "authentication failed: " + reason})
	c.log.Warn("authentication failure", "remote", remote, "reason", reason)
}

// Status performs a live firewall readback and returns enforcement status.
func (c *Controller) Status(ctx context.Context, now time.Time) Status {
	c.mu.Lock()
	internetView := c.buildPolicyInternetLocked(now)
	work := WorkloadView{Scope: c.cfg.Workload.Scope, User: c.cfg.Workload.User, Unit: c.cfg.Workload.Unit, Slice: c.cfg.Workload.Slice}
	info, rerr := c.resolver.Resolve()
	if rerr == nil {
		c.info, c.infoValid = info, true
		work.AnchorPath, work.UnitPath, work.CgroupLevel = info.AnchorPath, info.UnitPath, info.Level
		work.AnchorOK, work.InSlice = info.AnchorExists, info.UnitExists
	}
	tableOK, verr := c.fw.Verify(ctx)
	fwv := FirewallView{Backend: c.cfg.Firewall.Backend, Table: "inet " + firewall.TableName, TableOK: tableOK, Managed: true}
	if verr != nil {
		fwv.Error = verr.Error()
	}
	ready := rerr == nil && info.UnitExists && tableOK && verr == nil && c.lastApplyErr == ""
	reason := c.lastApplyErr
	if ready {
		reason = ""
	} else if reason == "" {
		switch {
		case rerr != nil:
			reason = rerr.Error()
		case !info.UnitExists:
			reason = "workload unit is not inside the anchor slice"
		case !tableOK:
			reason = "firewall table " + fwv.Table + " is not present"
		case verr != nil:
			reason = "firewall readback failed: " + verr.Error()
		}
	}
	c.ready, c.readyReason = ready, reason
	st := Status{
		Ready: ready, ReadyReason: reason, ServerTime: now.UTC(),
		DefaultAccess: config.FormatDuration(c.catalog.GlobalDefault),
		Internet:      internetView, Workload: work, Firewall: fwv,
	}
	if !c.lastApplied.IsZero() {
		t := c.lastApplied.UTC()
		st.LastAppliedAt = &t
	}
	c.mu.Unlock()
	if c.dns != nil {
		st.DNS = c.dns.Snapshot(now)
	} else {
		st.DNS = []dns.Snapshot{}
	}
	return st
}

func dedupeStrings(in []string) []string {
	sort.Strings(in)
	out := in[:0]
	for i, s := range in {
		if i == 0 || s != in[i-1] {
			out = append(out, s)
		}
	}
	return out
}
