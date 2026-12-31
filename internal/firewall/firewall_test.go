package firewall

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/pdostal/ai-hek/internal/config"
)

func mustPrefix(t *testing.T, s string) netip.Prefix {
	t.Helper()
	p, err := config.ParsePrefix(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRenderCorePolicy(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	grantEnd := now.Add(2 * time.Hour)
	dnsEnd := now.Add(30 * time.Minute)
	p := Policy{
		Now: now, CgroupPath: "user.slice/user-1000.slice/user@1000.service/ai-hek-workload.slice", CgroupLevel: 4,
		AllowDNS: true, AllowICMP: true, Internet: true, InternetPermit: now.Add(25 * time.Minute),
		LocalV4:       []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("192.0.2.1")},
		LocalV6:       []netip.Addr{netip.MustParseAddr("::1")},
		MgmtPorts:     []uint16{8080, 443},
		Allowed4:      []netip.Prefix{mustPrefix(t, "198.51.100.0/24")},
		AllowedDyn4:   []TimedPrefix{{Prefix: mustPrefix(t, "203.0.113.7/32"), ValidUntil: dnsEnd}},
		Protected4:    []netip.Prefix{mustPrefix(t, "10.0.0.0/8"), mustPrefix(t, "192.0.2.0/24")},
		ProtectedDyn4: []TimedPrefix{{Prefix: mustPrefix(t, "198.51.100.99/32"), ValidUntil: dnsEnd}},
		Targets: []TargetRules{
			{
				Static4: []netip.Prefix{mustPrefix(t, "192.0.2.10/32")},
				Dyn4:    []TimedPrefix{{Prefix: mustPrefix(t, "192.0.2.20/32"), ValidUntil: dnsEnd}},
				Ports:   []config.Port{{Proto: "tcp", Port: 22}, {Proto: "tcp", Port: 443}, {Proto: "udp", Port: 53}},
				Active:  true, Expires: grantEnd,
			},
			{
				Static4: []netip.Prefix{mustPrefix(t, "192.0.2.30/32")},
				Active:  false,
			},
		},
	}
	script, err := Render(p)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"table inet ai_hek\ndelete table inet ai_hek\n",
		`type filter hook output priority filter - 10; policy accept;`,
		`socket cgroupv2 level 4 "user.slice/user-1000.slice/user@1000.service/ai-hek-workload.slice" jump workload_out`,
		`ip daddr @mgmt_v4 tcp dport { 443, 8080 } drop`,
		`ct state established ct direction reply accept`,
		`ip daddr @targets_v4 drop`,
		`ip daddr @targets_dyn_v4 drop`,
		`ct label & 127 == 127 jump workload_in`,
		`ip daddr @g0_s_v4 tcp dport { 22, 443 } ct label set ct label | 127 accept`,
		`ip daddr @g0_s_v4 udp dport { 53 } ct label set ct label | 127 accept`,
		`198.51.100.99 timeout 1800s`,
		`0.0.0.0/0 timeout 1500s`,
	}
	for _, w := range want {
		if !strings.Contains(script, w) {
			t.Errorf("script missing %q\n%s", w, script)
		}
	}
	// A locked target has reserved sets but no grant rules.
	if strings.Contains(script, "g1_s_v4") {
		t.Errorf("locked target should have no grant sets or rules")
	}
	// Management deny must precede the allow rules and the inbound-reply rule.
	if strings.Index(script, "tcp dport { 443, 8080 } drop") > strings.Index(script, "udp dport 53") {
		t.Errorf("management drop must come before DNS allow")
	}
	replyIdx := strings.Index(script, "ct state established ct direction reply accept")
	if replyIdx < 0 || replyIdx < strings.Index(script, "tcp dport { 443, 8080 } drop") || replyIdx > strings.Index(script, "@targets_v4 drop") {
		t.Errorf("reply-direction accept must come after management drops and before target drops\n%s", script)
	}
	replyLine := script[replyIdx:]
	if nl := strings.Index(replyLine, "\n"); nl >= 0 {
		replyLine = replyLine[:nl]
	}
	if strings.Contains(replyLine, "127") {
		t.Errorf("inbound reply accept must not set conntrack label")
	}
	// Target reservation drop must precede allowed networks and internet.
	if strings.Index(script, "@targets_v4 drop") > strings.Index(script, "@allowed_v4") {
		t.Errorf("target reservation must precede allowed networks")
	}
}

func TestRenderInternetOffHasNoInternetSet(t *testing.T) {
	now := time.Now()
	script, err := Render(Policy{Now: now, CgroupPath: "system.slice/ai-hek-workload.slice", CgroupLevel: 2, Internet: false, AllowDNS: true, AllowICMP: true})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(script, "internet_v4") || strings.Contains(script, "internet_v6") {
		t.Fatal("internet sets/rules must be absent when internet is disabled")
	}
	if strings.Contains(script, "udp dport 53") == false || strings.Contains(script, "meta l4proto icmp accept") == false {
		t.Fatal("DNS and ICMP must remain when internet is disabled")
	}
}

func TestRenderRejectsUnsafeCgroup(t *testing.T) {
	bad := []string{`"; drop`, "system.slice/a\"b", "/system.slice/x", "../x", "system.slice/x\ny"}
	for _, p := range bad {
		if _, err := Render(Policy{Now: time.Now(), CgroupPath: p, CgroupLevel: 2}); err == nil {
			t.Errorf("cgroup path %q accepted", p)
		}
	}
	if _, err := Render(Policy{Now: time.Now(), CgroupPath: "system.slice/x", CgroupLevel: 0}); err == nil {
		t.Error("level 0 accepted")
	}
}

func TestRenderExpiredGrantOmitted(t *testing.T) {
	now := time.Now()
	script, err := Render(Policy{
		Now: now, CgroupPath: "system.slice/ai-hek-workload.slice", CgroupLevel: 2,
		Targets: []TargetRules{{Static4: []netip.Prefix{mustPrefix(t, "192.0.2.1/32")}, Active: true, Expires: now.Add(-time.Second)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(script, "g0_s_v4") {
		t.Fatal("expired grant must not produce grant sets/rules")
	}
	if !strings.Contains(script, "192.0.2.1/32") {
		t.Fatal("expired target must still be reserved")
	}
}

func TestRenderTargetPrecedenceOverProtectedAndAllowed(t *testing.T) {
	now := time.Now()
	p := Policy{
		Now: now, CgroupPath: "system.slice/ai-hek-workload.slice", CgroupLevel: 2,
		AllowDNS: true, AllowICMP: true, Internet: true,
		Protected4: []netip.Prefix{mustPrefix(t, "10.0.0.0/8")},
		Allowed4:   []netip.Prefix{mustPrefix(t, "10.1.2.0/24")},
		Targets: []TargetRules{{
			Static4: []netip.Prefix{mustPrefix(t, "10.1.2.50/32")},
			Active:  true, Expires: now.Add(time.Hour),
			Ports: []config.Port{{Proto: "tcp", Port: 443}},
		}},
	}
	script, err := Render(p)
	if err != nil {
		t.Fatal(err)
	}
	out := script
	grant := strings.Index(out, "ip daddr @g0_s_v4 tcp dport { 443 } ct label set ct label | 127 accept")
	targetDrop := strings.Index(out, "ip daddr @targets_v4 drop")
	allowed := strings.Index(out, "ip daddr @allowed_v4 ct label")
	internet := strings.Index(out, "ip daddr @internet_v4")
	if grant < 0 || targetDrop < 0 || allowed < 0 || internet < 0 {
		t.Fatalf("missing expected rules:\n%s", out)
	}
	if !(grant < targetDrop && targetDrop < allowed && allowed < internet) {
		t.Fatalf("wrong precedence order grant=%d targetDrop=%d allowed=%d internet=%d", grant, targetDrop, allowed, internet)
	}
	// With the target locked the reservation drop still precedes allowed_networks.
	p.Targets[0].Active = false
	script, err = Render(p)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Index(script, "ip daddr @targets_v4 drop") > strings.Index(script, "ip daddr @allowed_v4 ct label") {
		t.Fatal("locked target must beat allowed_networks")
	}
	// Target 10.1.2.50 is inside the protected /8; internet must exclude the /8.
	if !strings.Contains(script, "ip daddr @internet_v4 ip daddr != @protected_v4 ip daddr != @protected_dyn_v4") {
		t.Fatal("protected exclusion missing from internet rule")
	}
}
