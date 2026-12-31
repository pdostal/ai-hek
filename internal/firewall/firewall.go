package firewall

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pdostal/ai-hek/internal/config"
)

const (
	TableName = "ai_hek"
	// FlowLabel is the conntrack label bit set on flows accepted for the
	// controlled workload. It is re-checked on return traffic.
	FlowLabel = "127"
)

var safeCgroup = regexp.MustCompile(`^[A-Za-z0-9_.@/-]+$`)

// TimedPrefix is a prefix with an optional validity deadline (zero = permanent).
type TimedPrefix struct {
	Prefix     netip.Prefix
	ValidUntil time.Time
}

// TargetRules describes one configured target's reserved and grant state.
type TargetRules struct {
	Static4 []netip.Prefix
	Static6 []netip.Prefix
	Dyn4    []TimedPrefix // hostname-resolved /32 prefixes with DNS validity
	Dyn6    []TimedPrefix // hostname-resolved /128 prefixes with DNS validity
	Active  bool
	Expires time.Time // grant deadline
	Ports   []config.Port
}

// Policy is the complete desired state of inet ai_hek at one instant.
type Policy struct {
	Now            time.Time
	CgroupPath     string
	CgroupLevel    int
	AllowDNS       bool
	AllowICMP      bool
	Internet       bool      // effective generic internet permission
	InternetPermit time.Time // zero with Internet=true means no expiry (no DNS-backed reserved names)
	LocalV4        []netip.Addr
	LocalV6        []netip.Addr
	MgmtPorts      []uint16
	Allowed4       []netip.Prefix
	Allowed6       []netip.Prefix
	AllowedDyn4    []TimedPrefix
	AllowedDyn6    []TimedPrefix
	Protected4     []netip.Prefix
	Protected6     []netip.Prefix
	ProtectedDyn4  []TimedPrefix
	ProtectedDyn6  []TimedPrefix
	Targets        []TargetRules
}

// Render produces an atomic nftables script that replaces only table inet ai_hek.
func Render(p Policy) (string, error) {
	if p.Now.IsZero() {
		return "", fmt.Errorf("policy time is zero")
	}
	if p.CgroupLevel < 1 || !safeCgroup.MatchString(p.CgroupPath) || strings.Contains(p.CgroupPath, "..") || strings.HasPrefix(p.CgroupPath, "/") {
		return "", fmt.Errorf("invalid cgroup path or level")
	}
	var b strings.Builder
	line := func(format string, args ...any) {
		fmt.Fprintf(&b, format, args...)
		b.WriteByte('\n')
	}
	// Declare, delete and recreate in one transaction: atomic replacement of
	// our table only, with no gap and no effect on other tables.
	line("table inet %s", TableName)
	line("delete table inet %s", TableName)
	line("")
	line("table inet %s {", TableName)

	// Static interval sets.
	renderPrefixSet(&b, "protected_v4", "ipv4_addr", true, false, prefixes4(p.Protected4), p.Now)
	renderPrefixSet(&b, "protected_v6", "ipv6_addr", true, false, prefixes6(p.Protected6), p.Now)
	renderPrefixSet(&b, "allowed_v4", "ipv4_addr", true, false, prefixes4(p.Allowed4), p.Now)
	renderPrefixSet(&b, "allowed_v6", "ipv6_addr", true, false, prefixes6(p.Allowed6), p.Now)
	renderAddrSet(&b, "mgmt_v4", "ipv4_addr", true, false, addrs4(p.LocalV4), p.Now)
	renderAddrSet(&b, "mgmt_v6", "ipv6_addr", true, false, addrs6(p.LocalV6), p.Now)

	// Dynamic DNS-backed sets. Hash sets with timeout avoid interval auto-merge
	// surprises; every element carries its remaining DNS validity.
	renderTimedSet(&b, "protected_dyn_v4", "ipv4_addr", false, true, p.ProtectedDyn4, p.Now)
	renderTimedSet(&b, "protected_dyn_v6", "ipv6_addr", false, true, p.ProtectedDyn6, p.Now)
	renderTimedSet(&b, "allowed_dyn_v4", "ipv4_addr", false, true, p.AllowedDyn4, p.Now)
	renderTimedSet(&b, "allowed_dyn_v6", "ipv6_addr", false, true, p.AllowedDyn6, p.Now)

	// All configured targets are reserved, regardless of internet state.
	var allStatic4, allStatic6 []netip.Prefix
	var allDyn4, allDyn6 []TimedPrefix
	for _, t := range p.Targets {
		allStatic4 = append(allStatic4, t.Static4...)
		allStatic6 = append(allStatic6, t.Static6...)
		allDyn4 = append(allDyn4, dyn4(t.Dyn4)...)
		allDyn6 = append(allDyn6, dyn6(t.Dyn6)...)
	}
	renderPrefixSet(&b, "targets_v4", "ipv4_addr", true, false, prefixes4(allStatic4), p.Now)
	renderPrefixSet(&b, "targets_v6", "ipv6_addr", true, false, prefixes6(allStatic6), p.Now)
	renderTimedSet(&b, "targets_dyn_v4", "ipv4_addr", false, true, allDyn4, p.Now)
	renderTimedSet(&b, "targets_dyn_v6", "ipv6_addr", false, true, allDyn6, p.Now)

	// Active grant sets: static prefixes get the grant deadline; DNS addresses
	// get min(grant deadline, DNS validity). Static and dynamic are separate so
	// interval merging can never extend or shorten a different validity.
	active := make([]grantView, len(p.Targets))
	for i, t := range p.Targets {
		gv := grantView{index: i, t: t}
		if t.Active && t.Expires.After(p.Now) {
			gv.active = true
			renderTimedSetAt(&b, fmt.Sprintf("g%d_s_v4", i), "ipv4_addr", true, staticTimed(t.Static4, t.Expires), time.Time{}, p.Now)
			renderTimedSetAt(&b, fmt.Sprintf("g%d_s_v6", i), "ipv6_addr", true, staticTimed(t.Static6, t.Expires), time.Time{}, p.Now)
			renderTimedSetAt(&b, fmt.Sprintf("g%d_d_v4", i), "ipv4_addr", false, t.Dyn4, t.Expires, p.Now)
			renderTimedSetAt(&b, fmt.Sprintf("g%d_d_v6", i), "ipv6_addr", false, t.Dyn6, t.Expires, p.Now)
		}
		active[i] = gv
	}

	// The generic internet permit itself is a timed set so that a dead daemon
	// closes internet before DNS-backed reserved entries can expire.
	if p.Internet {
		var elems []string
		if p.InternetPermit.IsZero() {
			elems = []string{"0.0.0.0/0"}
		} else if p.InternetPermit.After(p.Now) {
			if _, ok := timeoutSecs(p.InternetPermit.Sub(p.Now)); ok {
				elems = []string{fmt.Sprintf("0.0.0.0/0 timeout %ds", secsCeil(p.InternetPermit.Sub(p.Now)))}
			}
		}
		if len(elems) > 0 {
			renderSetBlock(&b, "internet_v4", "ipv4_addr", true, true, elems)
		} else {
			p.Internet = false
		}
	}
	if p.Internet {
		var elems []string
		if p.InternetPermit.IsZero() {
			elems = []string{"::/0"}
		} else if p.InternetPermit.After(p.Now) {
			elems = []string{fmt.Sprintf("::/0 timeout %ds", secsCeil(p.InternetPermit.Sub(p.Now)))}
		}
		if len(elems) > 0 {
			renderSetBlock(&b, "internet_v6", "ipv6_addr", true, true, elems)
		} else {
			p.Internet = false
		}
	}

	// Output path: match workload sockets, evaluate policy in a dedicated chain.
	line("")
	line("\tchain output {")
	line("\t\ttype filter hook output priority filter - 10; policy accept;")
	line("\t\tsocket cgroupv2 level %d %q jump workload_out", p.CgroupLevel, p.CgroupPath)
	line("\t}")
	line("")
	line("\tchain workload_out {")

	// Management endpoints are unreachable regardless of grants, DNS or internet.
	if len(p.MgmtPorts) > 0 {
		ports := portList(p.MgmtPorts)
		if len(p.LocalV4) > 0 {
			line("\t\tip daddr @mgmt_v4 tcp dport { %s } drop", ports)
		}
		if len(p.LocalV6) > 0 {
			line("\t\tip6 daddr @mgmt_v6 tcp dport { %s } drop", ports)
		}
	}
	// Replies to connections initiated inbound to workload sockets are allowed
	// without granting new outbound access to protected networks or targets.
	line("\t\tct state established ct direction reply accept")
	if p.AllowDNS {
		line("\t\tudp dport 53 ct label set ct label | %s accept", FlowLabel)
		line("\t\ttcp dport 53 ct label set ct label | %s accept", FlowLabel)
	}
	if p.AllowICMP {
		line("\t\tmeta l4proto icmp accept")
		line("\t\tmeta l4proto icmpv6 accept")
	}

	// Active grants come before the target reservation drop, so an unlocked
	// target works while every locked target stays unreachable.
	for _, gv := range active {
		if !gv.active {
			continue
		}
		emitGrantAccepts(&b, gv, true)
	}

	// Locked targets: reserved against allowed_networks and generic internet.
	line("\t\tip daddr @targets_v4 drop")
	line("\t\tip6 daddr @targets_v6 drop")
	line("\t\tip daddr @targets_dyn_v4 drop")
	line("\t\tip6 daddr @targets_dyn_v6 drop")

	// Permanent and DNS-backed exceptions.
	line("\t\tip daddr @allowed_v4 ct label set ct label | %s accept", FlowLabel)
	line("\t\tip6 daddr @allowed_v6 ct label set ct label | %s accept", FlowLabel)
	line("\t\tip daddr @allowed_dyn_v4 ct label set ct label | %s accept", FlowLabel)
	line("\t\tip6 daddr @allowed_dyn_v6 ct label set ct label | %s accept", FlowLabel)

	if p.Internet {
		line("\t\tip daddr @internet_v4 ip daddr != @protected_v4 ip daddr != @protected_dyn_v4 ct label set ct label | %s accept", FlowLabel)
		line("\t\tip6 daddr @internet_v6 ip6 daddr != @protected_v6 ip6 daddr != @protected_dyn_v6 ct label set ct label | %s accept", FlowLabel)
	}
	line("\t\tdrop")
	line("\t}")

	// Return path: only packets belonging to flows labelled by workload_out
	// enter workload_in. Current policy decides whether they may continue.
	line("")
	line("\tchain input {")
	line("\t\ttype filter hook input priority filter - 10; policy accept;")
	line("\t\tct label & %s == %s jump workload_in", FlowLabel, FlowLabel)
	line("\t}")
	line("")
	line("\tchain workload_in {")
	if p.AllowDNS {
		line("\t\tudp sport 53 accept")
		line("\t\ttcp sport 53 accept")
	}
	if p.AllowICMP {
		line("\t\tmeta l4proto icmp accept")
		line("\t\tmeta l4proto icmpv6 accept")
	}
	for _, gv := range active {
		if gv.active {
			emitGrantAccepts(&b, gv, false)
		}
	}
	line("\t\tip saddr @targets_v4 drop")
	line("\t\tip6 saddr @targets_v6 drop")
	line("\t\tip saddr @targets_dyn_v4 drop")
	line("\t\tip6 saddr @targets_dyn_v6 drop")
	line("\t\tip saddr @allowed_v4 accept")
	line("\t\tip6 saddr @allowed_v6 accept")
	line("\t\tip saddr @allowed_dyn_v4 accept")
	line("\t\tip6 saddr @allowed_dyn_v6 accept")
	if p.Internet {
		line("\t\tip saddr @internet_v4 ip saddr != @protected_v4 ip saddr != @protected_dyn_v4 accept")
		line("\t\tip6 saddr @internet_v6 ip6 saddr != @protected_v6 ip6 saddr != @protected_dyn_v6 accept")
	}
	line("\t\tdrop")
	line("\t}")
	line("}")
	line("")
	return b.String(), nil
}

type grantView struct {
	index  int
	t      TargetRules
	active bool
}

func emitGrantAccepts(b *strings.Builder, gv grantView, outbound bool) {
	line := func(format string, args ...any) {
		fmt.Fprintf(b, format, args...)
		b.WriteByte('\n')
	}
	dir := "daddr"
	prt := "dport"
	if !outbound {
		dir, prt = "saddr", "sport"
	}
	label := fmt.Sprintf("ct label set ct label | %s ", FlowLabel)
	if outbound {
		label = "ct label set ct label | " + FlowLabel + " "
	} else {
		label = ""
	}
	accept := "accept"
	if outbound {
		accept = label + "accept"
	}
	sets4 := []string{fmt.Sprintf("@g%d_s_v4", gv.index), fmt.Sprintf("@g%d_d_v4", gv.index)}
	sets6 := []string{fmt.Sprintf("@g%d_s_v6", gv.index), fmt.Sprintf("@g%d_d_v6", gv.index)}
	if gv.t.Active && gv.t.Expires.IsZero() {
		// unreachable in normal use: grant without deadline is never emitted
		return
	}
	if len(gv.t.Ports) == 0 {
		for _, s := range sets4 {
			line("\t\tip %s %s %s", dir, s, accept)
		}
		for _, s := range sets6 {
			line("\t\tip6 %s %s %s", dir, s, accept)
		}
		return
	}
	byProto := map[string][]string{"tcp": {}, "udp": {}}
	for _, p := range gv.t.Ports {
		byProto[p.Proto] = append(byProto[p.Proto], strconv.Itoa(int(p.Port)))
	}
	for _, proto := range []string{"tcp", "udp"} {
		ports := byProto[proto]
		if len(ports) == 0 {
			continue
		}
		list := strings.Join(ports, ", ")
		for _, s := range sets4 {
			line("\t\tip %s %s %s %s { %s } %s", dir, s, proto, prt, list, accept)
		}
		for _, s := range sets6 {
			line("\t\tip6 %s %s %s %s { %s } %s", dir, s, proto, prt, list, accept)
		}
	}
}

func renderSetBlock(b *strings.Builder, name, typ string, interval, timeout bool, elems []string) {
	fmt.Fprintf(b, "\tset %s {\n", name)
	fmt.Fprintf(b, "\t\ttype %s\n", typ)
	var flags []string
	if interval {
		flags = append(flags, "interval")
	}
	if timeout {
		flags = append(flags, "timeout")
	}
	if len(flags) > 0 {
		fmt.Fprintf(b, "\t\tflags %s\n", strings.Join(flags, ", "))
	}
	if len(elems) > 0 {
		fmt.Fprintf(b, "\t\telements = { %s }\n", strings.Join(elems, ", "))
	}
	fmt.Fprintln(b, "\t}")
}

func renderPrefixSet(b *strings.Builder, name, typ string, interval, timeout bool, elems []string, now time.Time) {
	renderSetBlock(b, name, typ, interval, timeout, elems)
}

func renderAddrSet(b *strings.Builder, name, typ string, interval, timeout bool, elems []string, now time.Time) {
	renderSetBlock(b, name, typ, interval, timeout, elems)
}

func renderTimedSet(b *strings.Builder, name, typ string, interval, timeout bool, items []TimedPrefix, now time.Time) {
	renderTimedSetAt(b, name, typ, false, items, time.Time{}, now)
}

func renderTimedSetAt(b *strings.Builder, name, typ string, interval bool, items []TimedPrefix, capUntil time.Time, now time.Time) {
	var elems []string
	seen := map[string]bool{}
	for _, it := range items {
		until := it.ValidUntil
		if !capUntil.IsZero() && (until.IsZero() || capUntil.Before(until)) {
			until = capUntil
		}
		if until.IsZero() || !until.After(now) {
			continue
		}
		secs, ok := timeoutSecs(until.Sub(now))
		if !ok {
			continue
		}
		value := it.Prefix.Masked().String()
		if !interval {
			value = it.Prefix.Addr().Unmap().String()
		}
		elem := fmt.Sprintf("%s timeout %ds", value, secs)
		if !seen[elem] {
			seen[elem] = true
			elems = append(elems, elem)
		}
	}
	sort.Strings(elems)
	renderSetBlock(b, name, typ, interval, true, elems)
}

func timeoutSecs(d time.Duration) (int, bool) {
	if d < time.Second {
		return 0, false
	}
	return int(d / time.Second), true
}

func secsCeil(d time.Duration) int {
	s := int(d / time.Second)
	if d%time.Second != 0 {
		s++
	}
	if s < 1 {
		s = 1
	}
	return s
}

func prefixes4(in []netip.Prefix) []string {
	var out []string
	for _, p := range in {
		if p.Addr().Is4() {
			out = append(out, p.Masked().String())
		}
	}
	sort.Strings(out)
	return out
}

func prefixes6(in []netip.Prefix) []string {
	var out []string
	for _, p := range in {
		if p.Addr().Is6() && !p.Addr().Is4In6() {
			out = append(out, p.Masked().String())
		}
	}
	sort.Strings(out)
	return out
}

func prefixes4At(in []netip.Prefix, until time.Time) []TimedPrefix {
	var out []TimedPrefix
	for _, p := range in {
		if p.Addr().Is4() {
			out = append(out, TimedPrefix{Prefix: p.Masked(), ValidUntil: until})
		}
	}
	return out
}

func prefixes6At(in []netip.Prefix, until time.Time) []TimedPrefix {
	var out []TimedPrefix
	for _, p := range in {
		if p.Addr().Is6() && !p.Addr().Is4In6() {
			out = append(out, TimedPrefix{Prefix: p.Masked(), ValidUntil: until})
		}
	}
	return out
}

func addrs4(in []netip.Addr) []string {
	var out []string
	for _, a := range in {
		a = a.Unmap()
		if a.Is4() {
			out = append(out, netip.PrefixFrom(a, 32).String())
		}
	}
	sort.Strings(out)
	return dedupeStrings(out)
}

func addrs6(in []netip.Addr) []string {
	var out []string
	for _, a := range in {
		a = a.Unmap()
		if a.Is6() && !a.Is4In6() {
			out = append(out, netip.PrefixFrom(a, 128).String())
		}
	}
	sort.Strings(out)
	return dedupeStrings(out)
}

func dedupeStrings(in []string) []string {
	out := in[:0]
	for i, s := range in {
		if i == 0 || s != in[i-1] {
			out = append(out, s)
		}
	}
	return out
}

func staticTimed(in []netip.Prefix, until time.Time) []TimedPrefix {
	var out []TimedPrefix
	for _, p := range in {
		out = append(out, TimedPrefix{Prefix: p.Masked(), ValidUntil: until})
	}
	return out
}

func dyn4(in []TimedPrefix) []TimedPrefix {
	var out []TimedPrefix
	for _, d := range in {
		if d.Prefix.Addr().Is4() {
			out = append(out, TimedPrefix{Prefix: d.Prefix, ValidUntil: d.ValidUntil})
		}
	}
	return out
}

func dyn6(in []TimedPrefix) []TimedPrefix {
	var out []TimedPrefix
	for _, d := range in {
		if d.Prefix.Addr().Is6() && !d.Prefix.Addr().Is4In6() {
			out = append(out, TimedPrefix{Prefix: d.Prefix, ValidUntil: d.ValidUntil})
		}
	}
	return out
}

func portList(ports []uint16) string {
	seen := map[uint16]bool{}
	var list []string
	for _, p := range ports {
		if !seen[p] {
			seen[p] = true
			list = append(list, strconv.Itoa(int(p)))
		}
	}
	sort.Slice(list, func(i, j int) bool {
		a, _ := strconv.Atoi(list[i])
		b, _ := strconv.Atoi(list[j])
		return a < b
	})
	return strings.Join(list, ", ")
}

// ScriptForTestSetAll is not exported; tests in this package use Render directly.
var _ = time.Second
