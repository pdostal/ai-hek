//go:build kernel

package tests

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pdostal/ai-hek/internal/config"
	"github.com/pdostal/ai-hek/internal/firewall"
)

// TestNFTablesLoadsRenderedPolicy requires root or CAP_NET_ADMIN plus the nft
// and unshare binaries. It loads the full rendered policy in a private network
// namespace, so it never touches the host's real ruleset.
func TestNFTablesLoadsRenderedPolicy(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Fatal("kernel tests require root (or equivalent CAP_NET_ADMIN/CAP_SYS_ADMIN)")
	}
	for _, bin := range []string{"nft", "unshare"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Fatalf("kernel test prerequisite missing: %s", bin)
		}
	}
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		t.Fatal("kernel test requires a cgroup v2 hierarchy at /sys/fs/cgroup")
	}
	rel := fmt.Sprintf("ai-hek-kernel-test-%d.slice", os.Getpid())
	abs := filepath.Join("/sys/fs/cgroup", rel)
	if err := os.Mkdir(abs, 0o755); err != nil {
		t.Fatalf("cannot create temporary cgroup %s (need writable cgroup v2 root): %v", abs, err)
	}
	t.Cleanup(func() { _ = os.Remove(abs) })

	now := time.Now()
	load := func(name string, p firewall.Policy) {
		t.Helper()
		script, err := firewall.Render(p)
		if err != nil {
			t.Fatalf("%s: render: %v", name, err)
		}
		cmd := exec.Command("unshare", "-n", "nft", "-f", "-")
		cmd.Stdin = strings.NewReader(script)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: kernel rejected rendered policy: %v\n%s", name, err, out)
		}
	}

	base := firewall.Policy{
		Now: now, CgroupPath: rel, CgroupLevel: 1,
		AllowDNS: true, AllowICMP: true,
		LocalV4:       []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		MgmtPorts:     []uint16{8080},
		Protected4:    []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("127.0.0.0/8")},
		ProtectedDyn4: []firewall.TimedPrefix{{Prefix: netip.MustParsePrefix("198.51.100.20/32"), ValidUntil: now.Add(10 * time.Minute)}},
		AllowedDyn4:   []firewall.TimedPrefix{{Prefix: netip.MustParsePrefix("198.51.100.21/32"), ValidUntil: now.Add(10 * time.Minute)}},
		Targets: []firewall.TargetRules{
			{
				Static4: []netip.Prefix{netip.MustParsePrefix("203.0.113.10/32")},
				Dyn4:    []firewall.TimedPrefix{{Prefix: netip.MustParsePrefix("203.0.113.11/32"), ValidUntil: now.Add(10 * time.Minute)}},
				Active:  true, Expires: now.Add(time.Hour),
				Ports: []config.Port{{Proto: "tcp", Port: 443}},
			},
			{
				Static4: []netip.Prefix{netip.MustParsePrefix("203.0.113.20/32")},
				Active:  false,
			},
		},
		Internet: true, InternetPermit: now.Add(9 * time.Minute),
	}
	load("internet-on-grants-timed", base)

	off := base
	off.Internet = false
	off.InternetPermit = time.Time{}
	off.Targets = []firewall.TargetRules{base.Targets[1]}
	load("internet-off-no-grants", off)

	allowedOnly := base
	allowedOnly.Protected4 = append(allowedOnly.Protected4, netip.MustParsePrefix("192.168.50.0/24"))
	allowedOnly.Allowed4 = []netip.Prefix{netip.MustParsePrefix("192.168.50.10/32")}
	load("allowed-exception", allowedOnly)
}
