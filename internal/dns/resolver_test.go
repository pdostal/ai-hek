package dns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

type fakeQuerier struct {
	mu      sync.Mutex
	results map[string]QueryResult
	errs    map[string]error
	calls   int
}

func (f *fakeQuerier) Query(_ context.Context, name string, qtype uint16) (QueryResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	key := name + "/" + mdns.TypeToString[qtype]
	if err := f.errs[key]; err != nil {
		return QueryResult{}, err
	}
	if r, ok := f.results[key]; ok {
		return r, nil
	}
	return QueryResult{RCode: mdns.RcodeNameError}, nil
}

func (f *fakeQuerier) set(key string, r QueryResult, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.results == nil {
		f.results = map[string]QueryResult{}
		f.errs = map[string]error{}
	}
	if err != nil {
		f.errs[key] = err
		delete(f.results, key)
	} else {
		f.results[key] = r
		delete(f.errs, key)
	}
}

func TestManagerTTLAndFailureRetention(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	fq := &fakeQuerier{}
	m := NewManager(Config{RefreshInterval: 60 * time.Second, QueryTimeout: time.Second, RespectTTL: true}, fq, func() time.Time { return now }, nil)
	m.SetNames([]string{"api.example.net"})
	fq.set("api.example.net/A", QueryResult{RCode: mdns.RcodeSuccess, Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.10")}, TTL: 30 * time.Second}, nil)
	fq.set("api.example.net/AAAA", QueryResult{RCode: mdns.RcodeSuccess, Addrs: []netip.Addr{netip.MustParseAddr("2001:db8::10")}, TTL: 30 * time.Second}, nil)
	if n := m.RefreshAll(context.Background()); n != 1 {
		t.Fatalf("changed=%d", n)
	}
	v4, v6 := m.ValidAddrs("api.example.net", now)
	if len(v4) != 1 || len(v6) != 1 || v4[0].Addr.String() != "192.0.2.10" {
		t.Fatalf("valid addrs: %v %v", v4, v6)
	}
	// Temporary failure retains the last addresses while their TTL is valid.
	now = now.Add(20 * time.Second)
	fq.set("api.example.net/A", QueryResult{}, errors.New("timeout"))
	fq.set("api.example.net/AAAA", QueryResult{RCode: mdns.RcodeNameError}, nil)
	m.RefreshAll(context.Background())
	v4, v6 = m.ValidAddrs("api.example.net", now)
	if len(v4) != 1 || len(v6) != 1 {
		t.Fatalf("stale addresses should remain valid: %v %v", v4, v6)
	}
	snap := m.Snapshot(now)[0]
	if snap.V4.Status != StatusError || snap.V6.Status != StatusNXDomain || len(snap.V4.Addresses) != 1 || snap.V4.Error == "" {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	// After TTL expiry nothing is usable.
	now = now.Add(11 * time.Second)
	v4, v6 = m.ValidAddrs("api.example.net", now)
	if len(v4) != 0 || len(v6) != 0 {
		t.Fatalf("expired addresses must not be valid: %v %v", v4, v6)
	}
	if snap := m.Snapshot(now)[0]; snap.V4.Status != StatusError || len(snap.V4.Addresses) != 0 || len(snap.V6.Addresses) != 0 {
		t.Fatalf("expired snapshot: %+v", snap)
	}
	// Recovery replaces the old set.
	fq.set("api.example.net/A", QueryResult{RCode: mdns.RcodeSuccess, Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.20")}, TTL: 45 * time.Second}, nil)
	fq.set("api.example.net/AAAA", QueryResult{RCode: mdns.RcodeSuccess, Addrs: nil, TTL: 45 * time.Second}, nil)
	m.RefreshAll(context.Background())
	v4, _ = m.ValidAddrs("api.example.net", now)
	if len(v4) != 1 || v4[0].Addr.String() != "192.0.2.20" {
		t.Fatalf("recovered addrs: %v", v4)
	}
	if snap := m.Snapshot(now)[0]; snap.V4.Status != StatusOK || snap.V6.Status != StatusEmpty {
		t.Fatalf("recovery snapshot: %+v", snap)
	}
}

func TestManagerRespectTTLFalseUsesRefreshInterval(t *testing.T) {
	now := time.Unix(1000, 0)
	fq := &fakeQuerier{}
	m := NewManager(Config{RefreshInterval: 60 * time.Second, QueryTimeout: time.Second, RespectTTL: false}, fq, func() time.Time { return now }, nil)
	m.SetNames([]string{"a.example"})
	fq.set("a.example/A", QueryResult{RCode: mdns.RcodeSuccess, Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}, TTL: 5 * time.Second}, nil)
	m.RefreshAll(context.Background())
	v4, _ := m.ValidAddrs("a.example", now.Add(59*time.Second))
	if len(v4) != 1 {
		t.Fatal("address should be valid until refresh interval when TTL is ignored")
	}
	v4, _ = m.ValidAddrs("a.example", now.Add(61*time.Second))
	if len(v4) != 0 {
		t.Fatal("address should expire after refresh interval")
	}
}

func TestManagerReconfigureUpdatesSettingsAndTTL(t *testing.T) {
	now := time.Unix(1000, 0)
	fq := &fakeQuerier{}
	m := NewManager(Config{RefreshInterval: 60 * time.Second, QueryTimeout: time.Second, RespectTTL: true}, fq, func() time.Time { return now }, nil)
	m.SetNames([]string{"a.example"})
	fq.set("a.example/A", QueryResult{RCode: mdns.RcodeSuccess, Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}, TTL: 5 * time.Minute}, nil)
	m.RefreshAll(context.Background())

	cfg, q := m.Settings()
	if !cfg.RespectTTL || cfg.RefreshInterval != 60*time.Second || q != fq {
		t.Fatalf("initial settings = %+v q=%v", cfg, q)
	}
	m.Reconfigure(Config{RefreshInterval: 42 * time.Second, QueryTimeout: 2 * time.Second, RespectTTL: false}, fq)
	cfg, q = m.Settings()
	if cfg.RespectTTL || cfg.RefreshInterval != 42*time.Second || cfg.QueryTimeout != 2*time.Second || q != fq {
		t.Fatalf("reconfigured settings = %+v q=%v", cfg, q)
	}
	fq.set("a.example/A", QueryResult{RCode: mdns.RcodeSuccess, Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.2")}, TTL: 5 * time.Minute}, nil)
	m.RefreshAll(context.Background())
	if v4, _ := m.ValidAddrs("a.example", now.Add(41*time.Second)); len(v4) != 1 || v4[0].Addr.String() != "192.0.2.2" {
		t.Fatalf("reconfigured TTL not applied: %v", v4)
	}
	if v4, _ := m.ValidAddrs("a.example", now.Add(43*time.Second)); len(v4) != 0 {
		t.Fatalf("old TTL still applied: %v", v4)
	}
	other := &fakeQuerier{}
	m.Reconfigure(cfg, other)
	if _, got := m.Settings(); got != other {
		t.Fatal("querier was not replaced")
	}
}

func TestClientFollowsCNAMEAndRecordsMinTTL(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("local UDP unavailable: %v", err)
	}
	addr := pc.LocalAddr().String()
	handler := mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		resp := new(mdns.Msg)
		resp.SetReply(r)
		q := r.Question[0]
		if q.Name == "alias.example." && q.Qtype == mdns.TypeA {
			resp.Answer = append(resp.Answer, &mdns.CNAME{Hdr: mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeCNAME, Class: mdns.ClassINET, Ttl: 300}, Target: "real.example."})
		}
		if q.Name == "real.example." && q.Qtype == mdns.TypeA {
			resp.Answer = append(resp.Answer, &mdns.A{Hdr: mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 42}, A: net.ParseIP("192.0.2.55")})
		}
		_ = w.WriteMsg(resp)
	})
	srv := &mdns.Server{PacketConn: pc, Handler: handler}
	go srv.ActivateAndServe()
	defer srv.Shutdown()
	_ = addr
	c := &Client{Servers: []string{addr}, Timeout: 2 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	res, err := c.Query(ctx, "alias.example", mdns.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Addrs) != 1 || res.Addrs[0].String() != "192.0.2.55" || res.TTL != 42*time.Second {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestClientCandidatesUseSearchDomains(t *testing.T) {
	c := &Client{Search: []string{"example.internal", "corp.example"}, Ndots: 1}
	got := c.candidates("intranet")
	want := []string{"intranet.example.internal", "intranet.corp.example", "intranet"}
	if len(got) != len(want) {
		t.Fatalf("candidates=%v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("candidates=%v want %v", got, want)
		}
	}
	if got := c.candidates("app.example.net"); len(got) != 1 || got[0] != "app.example.net" {
		t.Fatalf("FQDN should not use search: %v", got)
	}
	if got := c.candidates("intranet."); len(got) != 1 || got[0] != "intranet" {
		t.Fatalf("absolute name should not use search: %v", got)
	}
}

func TestClientUsesSearchDomainForSingleLabel(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("local UDP unavailable: %v", err)
	}
	addr := pc.LocalAddr().String()
	handler := mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		resp := new(mdns.Msg)
		resp.SetReply(r)
		q := r.Question[0]
		if q.Name == "intranet.example.internal." && q.Qtype == mdns.TypeA {
			resp.Answer = append(resp.Answer, &mdns.A{Hdr: mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 120}, A: net.ParseIP("192.0.2.99")})
		} else {
			resp.Rcode = mdns.RcodeNameError
		}
		_ = w.WriteMsg(resp)
	})
	srv := &mdns.Server{PacketConn: pc, Handler: handler}
	go srv.ActivateAndServe()
	defer srv.Shutdown()
	c := &Client{Servers: []string{addr}, Timeout: 2 * time.Second, Search: []string{"example.internal"}, Ndots: 1}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	res, err := c.Query(ctx, "intranet", mdns.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Addrs) != 1 || res.Addrs[0].String() != "192.0.2.99" {
		t.Fatalf("unexpected search result: %+v", res)
	}
}
