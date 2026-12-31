package dns

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"
)

// QueryResult is one resolver answer for a single name and address family.
type QueryResult struct {
	RCode int
	Addrs []netip.Addr
	TTL   time.Duration
}

// Querier performs one A or AAAA lookup.
type Querier interface {
	Query(ctx context.Context, name string, qtype uint16) (QueryResult, error)
}

// Client is the production DNS client. It follows CNAME chains and uses UDP
// with TCP fallback on truncation.
type Client struct {
	Servers []string
	Timeout time.Duration
	Search  []string
	Ndots   int
}

// NewClient loads resolvers from config or /etc/resolv.conf.
func NewClient(resolvers []string, timeout time.Duration) (*Client, error) {
	var servers, search []string
	ndots := 1
	if len(resolvers) > 0 {
		for _, s := range resolvers {
			servers = append(servers, net.JoinHostPort(s, "53"))
		}
	} else {
		rc, err := mdns.ClientConfigFromFile("/etc/resolv.conf")
		if err == nil {
			for _, s := range rc.Servers {
				servers = append(servers, net.JoinHostPort(s, rc.Port))
			}
			for _, d := range rc.Search {
				d = strings.TrimSuffix(strings.TrimSpace(d), ".")
				if d != "" && d != "." {
					search = append(search, d)
				}
			}
			if rc.Ndots > 0 {
				ndots = rc.Ndots
			}
		}
	}
	if len(servers) == 0 {
		return nil, errors.New("no DNS resolvers configured or found in /etc/resolv.conf")
	}
	return &Client{Servers: servers, Timeout: timeout, Search: search, Ndots: ndots}, nil
}

// candidates applies resolv.conf ndots/search rules for non-absolute names.
func (c *Client) candidates(name string) []string {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil
	}
	if strings.HasSuffix(name, ".") {
		return []string{strings.TrimSuffix(name, ".")}
	}
	ndots := c.Ndots
	if ndots <= 0 {
		ndots = 1
	}
	if strings.Count(name, ".") >= ndots {
		return []string{name}
	}
	var out []string
	seen := map[string]bool{}
	add := func(v string) {
		v = strings.TrimSuffix(strings.TrimSpace(v), ".")
		if v != "" && !seen[strings.ToLower(v)] {
			seen[strings.ToLower(v)] = true
			out = append(out, v)
		}
	}
	for _, d := range c.Search {
		d = strings.TrimSuffix(strings.TrimSpace(d), ".")
		if d != "" && d != "." {
			add(name + "." + d)
		}
	}
	add(name)
	return out
}

// Query tries search-domain candidates (for single-label or below-ndots
// hostnames) and then the absolute name. CNAME targets are always absolute.
func (c *Client) Query(ctx context.Context, name string, qtype uint16) (QueryResult, error) {
	var last QueryResult
	haveLast := false
	var lastErr error
	for _, cand := range c.candidates(name) {
		res, err := c.queryDepth(ctx, cand, qtype, 0)
		if err != nil {
			lastErr = err
			continue
		}
		if res.RCode == mdns.RcodeSuccess && len(res.Addrs) > 0 {
			return res, nil
		}
		last, haveLast = res, true
	}
	if haveLast {
		return last, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no DNS candidates for %q", name)
	}
	return QueryResult{}, lastErr
}

func (c *Client) queryDepth(ctx context.Context, name string, qtype uint16, depth int) (QueryResult, error) {
	if depth > 8 {
		return QueryResult{}, fmt.Errorf("CNAME chain for %s is too deep", name)
	}
	fqdn := mdns.Fqdn(name)
	msg := new(mdns.Msg)
	msg.SetQuestion(fqdn, qtype)
	msg.RecursionDesired = true

	var resp *mdns.Msg
	var lastErr error
	for _, server := range c.Servers {
		if ctx.Err() != nil {
			return QueryResult{}, ctx.Err()
		}
		client := &mdns.Client{Net: "udp", Timeout: c.Timeout}
		r, _, err := client.ExchangeContext(ctx, msg, server)
		if err == nil && r != nil && r.Truncated {
			tcp := &mdns.Client{Net: "tcp", Timeout: c.Timeout}
			r, _, err = tcp.ExchangeContext(ctx, msg, server)
		}
		if err != nil {
			lastErr = err
			continue
		}
		resp = r
		break
	}
	if resp == nil {
		if lastErr == nil {
			lastErr = errors.New("no response")
		}
		return QueryResult{}, fmt.Errorf("query %s: %w", name, lastErr)
	}

	res := QueryResult{RCode: resp.Rcode}
	minTTL := uint32(0)
	var cnameTarget string
	for _, rr := range resp.Answer {
		switch v := rr.(type) {
		case *mdns.A:
			if qtype != mdns.TypeA {
				continue
			}
			a, ok := netip.AddrFromSlice(v.A)
			if !ok {
				continue
			}
			res.Addrs = append(res.Addrs, a.Unmap())
			minTTL = setMinTTL(minTTL, v.Hdr.Ttl)
		case *mdns.AAAA:
			if qtype != mdns.TypeAAAA {
				continue
			}
			a, ok := netip.AddrFromSlice(v.AAAA)
			if !ok {
				continue
			}
			res.Addrs = append(res.Addrs, a.Unmap())
			minTTL = setMinTTL(minTTL, v.Hdr.Ttl)
		case *mdns.CNAME:
			minTTL = setMinTTL(minTTL, v.Hdr.Ttl)
			cnameTarget = v.Target
		}
	}
	res.Addrs = dedupeAddrs(res.Addrs)
	if len(res.Addrs) == 0 && resp.Rcode == mdns.RcodeSuccess && cnameTarget != "" {
		next, err := c.queryDepth(ctx, strings.TrimSuffix(cnameTarget, "."), qtype, depth+1)
		if err != nil {
			return QueryResult{}, err
		}
		next.Addrs = dedupeAddrs(next.Addrs)
		if minTTL > 0 {
			cnameTTL := time.Duration(minTTL) * time.Second
			if next.TTL == 0 || cnameTTL < next.TTL {
				next.TTL = cnameTTL
			}
		}
		return next, nil
	}
	if minTTL == 0 {
		minTTL = 30
	}
	res.TTL = time.Duration(minTTL) * time.Second
	return res, nil
}

func setMinTTL(cur, candidate uint32) uint32 {
	if cur == 0 || candidate < cur {
		return candidate
	}
	return cur
}

func dedupeAddrs(in []netip.Addr) []netip.Addr {
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	for _, a := range in {
		a = a.Unmap()
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out
}

const (
	StatusOK       = "ok"
	StatusEmpty    = "empty"
	StatusNXDomain = "nxdomain"
	StatusError    = "error"
)

// AddrTTL is one resolved address with its validity deadline.
type AddrTTL struct {
	Name       string
	Addr       netip.Addr
	ValidUntil time.Time
}

// FamilyState keeps current and last-known addresses for one family. Last-known
// addresses are only used while now < ValidUntil.
type FamilyState struct {
	Status      string
	Addrs       []AddrTTL
	LastAttempt time.Time
	LastSuccess time.Time
	LastError   string
}

// NameState is the per-name state for A and AAAA.
type NameState struct {
	Name string
	V4   FamilyState
	V6   FamilyState
}

// FamilySnapshot is a read-only view for the API and UI.
type FamilySnapshot struct {
	Status      string     `json:"status"`
	Addresses   []string   `json:"addresses"`
	ValidUntil  *time.Time `json:"valid_until,omitempty"`
	LastAttempt *time.Time `json:"last_attempt,omitempty"`
	LastSuccess *time.Time `json:"last_success,omitempty"`
	Error       string     `json:"error,omitempty"`
}

// Snapshot is the read-only DNS view of one name.
type Snapshot struct {
	Name string         `json:"name"`
	V4   FamilySnapshot `json:"ipv4"`
	V6   FamilySnapshot `json:"ipv6"`
}

// Config controls refresh behaviour.
type Config struct {
	RefreshInterval time.Duration
	QueryTimeout    time.Duration
	RespectTTL      bool
}

// Manager resolves configured names and keeps their TTL state.
type Manager struct {
	q     Querier
	cfg   Config
	now   func() time.Time
	log   *slog.Logger
	mu    sync.RWMutex
	names []string
	state map[string]*NameState
	wake  chan struct{}
}

// NewManager creates a DNS manager. If q is nil the caller must set one before
// refreshing.
func NewManager(cfg Config, q Querier, now func() time.Time, log *slog.Logger) *Manager {
	if now == nil {
		now = time.Now
	}
	if log == nil {
		log = slog.Default()
	}
	return &Manager{q: q, cfg: cfg, now: now, log: log, state: map[string]*NameState{}, wake: make(chan struct{}, 1)}
}

// Settings returns the current DNS configuration and querier for rollback.
func (m *Manager) Settings() (Config, Querier) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg, m.q
}

// Reconfigure updates refresh/TTL behaviour and the querier, and wakes the Run
// loop so schedule changes take effect.
func (m *Manager) Reconfigure(cfg Config, q Querier) {
	m.mu.Lock()
	m.cfg = cfg
	m.q = q
	m.mu.Unlock()
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// SetNames registers the configured hostnames.
func (m *Manager) SetNames(names []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	uniq := map[string]bool{}
	m.names = m.names[:0]
	for _, n := range names {
		n = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n), "."))
		if n != "" && !uniq[n] {
			uniq[n] = true
			m.names = append(m.names, n)
		}
		if _, ok := m.state[n]; !ok {
			m.state[n] = &NameState{Name: n, V4: FamilyState{Status: "pending"}, V6: FamilyState{Status: "pending"}}
		}
	}
	m.names = append([]string(nil), m.names...)
	sort.Strings(m.names)
}

// RefreshAll refreshes every registered name and returns the number of names
// whose effective state changed.
func (m *Manager) RefreshAll(ctx context.Context) int {
	m.mu.RLock()
	names := append([]string(nil), m.names...)
	m.mu.RUnlock()
	changed := 0
	for _, name := range names {
		if m.refreshName(ctx, name) {
			changed++
		}
	}
	return changed
}

func (m *Manager) refreshName(ctx context.Context, name string) bool {
	changed := false
	for _, fam := range []struct {
		qtype uint16
		v4    bool
	}{{mdns.TypeA, true}, {mdns.TypeAAAA, false}} {
		now := m.now()
		before := m.familySnapshot(name, fam.v4, now)
		m.mu.RLock()
		q, cfg := m.q, m.cfg
		m.mu.RUnlock()
		var res QueryResult
		var err error
		if q == nil {
			err = errors.New("no DNS querier configured")
		} else {
			qctx, cancel := context.WithTimeout(ctx, cfg.QueryTimeout)
			res, err = q.Query(qctx, name, fam.qtype)
			cancel()
		}
		m.mu.Lock()
		st := m.state[name]
		if st == nil {
			st = &NameState{Name: name}
			m.state[name] = st
			changed = true
		}
		fs := &st.V4
		if !fam.v4 {
			fs = &st.V6
		}
		fs.LastAttempt = now
		switch {
		case err != nil:
			fs.Status, fs.LastError = StatusError, err.Error()
			m.log.Warn("dns query failed", "name", name, "family", familyName(fam.v4), "error", err)
		case res.RCode == mdns.RcodeNameError:
			fs.Status, fs.LastError = StatusNXDomain, "NXDOMAIN"
			m.log.Warn("dns name does not exist", "name", name, "family", familyName(fam.v4))
		case res.RCode != mdns.RcodeSuccess:
			fs.Status, fs.LastError = StatusError, "DNS rcode "+mdns.RcodeToString[res.RCode]
		case len(res.Addrs) == 0:
			fs.Status, fs.LastError = StatusEmpty, ""
		default:
			ttl := res.TTL
			if !cfg.RespectTTL || ttl <= 0 {
				ttl = cfg.RefreshInterval
			}
			if ttl < time.Second {
				ttl = time.Second
			}
			valid := now.Add(ttl)
			var addrs []AddrTTL
			for _, a := range res.Addrs {
				if familyName(fam.v4) == "ipv4" && !a.Is4() {
					continue
				}
				if familyName(fam.v4) == "ipv6" && !a.Is6() {
					continue
				}
				addrs = append(addrs, AddrTTL{Name: name, Addr: a, ValidUntil: valid})
			}
			if len(addrs) == 0 {
				fs.Status, fs.LastError = StatusEmpty, ""
			} else {
				fs.Status, fs.LastError, fs.Addrs, fs.LastSuccess = StatusOK, "", addrs, now
			}
		}
		m.mu.Unlock()
		if before.Status != m.familySnapshot(name, fam.v4, m.now()).Status {
			changed = true
		}
	}
	return changed
}

func familyName(v4 bool) string {
	if v4 {
		return "ipv4"
	}
	return "ipv6"
}

// ValidAddrs returns addresses whose validity has not expired.
func (m *Manager) ValidAddrs(name string, now time.Time) (v4, v6 []AddrTTL) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	st := m.state[strings.ToLower(strings.TrimSuffix(name, "."))]
	if st == nil {
		return nil, nil
	}
	for _, a := range st.V4.Addrs {
		if now.Before(a.ValidUntil) {
			v4 = append(v4, a)
		}
	}
	for _, a := range st.V6.Addrs {
		if now.Before(a.ValidUntil) {
			v6 = append(v6, a)
		}
	}
	return v4, v6
}

// Name returns the state of one name, including stale last-known addresses.
func (m *Manager) Name(name string) (NameState, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	st, ok := m.state[strings.ToLower(strings.TrimSuffix(name, "."))]
	if !ok {
		return NameState{}, false
	}
	return cloneState(st), true
}

func cloneState(st *NameState) NameState {
	out := *st
	out.V4.Addrs = append([]AddrTTL(nil), st.V4.Addrs...)
	out.V6.Addrs = append([]AddrTTL(nil), st.V6.Addrs...)
	return out
}

func (m *Manager) familySnapshot(name string, v4 bool, now time.Time) FamilySnapshot {
	st, ok := m.Name(name)
	if !ok {
		return FamilySnapshot{Status: "pending"}
	}
	fs := st.V4
	if !v4 {
		fs = st.V6
	}
	out := FamilySnapshot{Status: fs.Status, Error: fs.LastError}
	if !fs.LastAttempt.IsZero() {
		t := fs.LastAttempt
		out.LastAttempt = &t
	}
	if !fs.LastSuccess.IsZero() {
		t := fs.LastSuccess
		out.LastSuccess = &t
	}
	var expiry time.Time
	for _, a := range fs.Addrs {
		if now.Before(a.ValidUntil) {
			out.Addresses = append(out.Addresses, a.Addr.String())
			if expiry.IsZero() || a.ValidUntil.Before(expiry) {
				expiry = a.ValidUntil
			}
		}
	}
	sort.Strings(out.Addresses)
	if out.Addresses == nil {
		out.Addresses = []string{}
	}
	if !expiry.IsZero() {
		out.ValidUntil = &expiry
	}
	return out
}

// Snapshot returns the current DNS view for the API and UI.
func (m *Manager) Snapshot(now time.Time) []Snapshot {
	m.mu.RLock()
	names := append([]string(nil), m.names...)
	m.mu.RUnlock()
	out := make([]Snapshot, 0, len(names))
	for _, n := range names {
		out = append(out, Snapshot{Name: n, V4: m.familySnapshot(n, true, now), V6: m.familySnapshot(n, false, now)})
	}
	return out
}

// NextDue returns when the next refresh should run.
func (m *Manager) NextDue(now time.Time) time.Time {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var due time.Time
	consider := func(t time.Time) {
		if t.IsZero() {
			return
		}
		if due.IsZero() || t.Before(due) {
			due = t
		}
	}
	margin := m.cfg.RefreshInterval / 4
	if margin > 5*time.Second {
		margin = 5 * time.Second
	}
	if margin < 250*time.Millisecond {
		margin = 250 * time.Millisecond
	}
	for _, n := range m.names {
		st := m.state[n]
		if st == nil {
			consider(now)
			continue
		}
		for _, fs := range []FamilyState{st.V4, st.V6} {
			if fs.LastAttempt.IsZero() {
				consider(now)
			} else {
				consider(fs.LastAttempt.Add(m.cfg.RefreshInterval))
			}
			for _, a := range fs.Addrs {
				if now.Before(a.ValidUntil) {
					consider(a.ValidUntil.Add(-margin))
				}
			}
		}
	}
	return due
}

// Run refreshes names on schedule until ctx is cancelled. onRefresh is called
// after each refresh cycle.
func (m *Manager) Run(ctx context.Context, onRefresh func()) {
	for {
		due := m.NextDue(m.now())
		wait := time.Hour
		if !due.IsZero() {
			wait = time.Until(due)
			if wait < 0 {
				wait = 0
			}
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-m.wake:
			timer.Stop()
			continue
		case <-timer.C:
			m.RefreshAll(ctx)
			if onRefresh != nil {
				onRefresh()
			}
		}
	}
}
