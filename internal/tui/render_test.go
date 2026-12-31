package tui

import (
	"strings"
	"testing"

	"github.com/pdostal/ai-hek/internal/app"
)

func sampleStatus() app.Status {
	return app.Status{
		Ready:    true,
		Internet: app.InternetView{Enabled: true, Effective: true},
		Workload: app.WorkloadView{Unit: "workload.service", InSlice: true},
		Firewall: app.FirewallView{Backend: "auto"},
	}
}

func TestRenderStatusAndTargets(t *testing.T) {
	m := &Model{}
	m.ApplySnapshot(sampleStatus(), sampleTargets())
	m.SetFilter("cross")
	lines := Render(m, 140, 24, false)
	joined := strings.Join(lines, "\n")
	for _, want := range []string{
		"Ready", "Firewall: nftables", "Container: workload running", "Internet: on",
		"Duration: default", "Filter: cross_", "> crossroad", "unlocked 1h",
		"198.51.100.3", "443/tcp",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("render missing %q:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "podhouse") {
		t.Fatalf("filtered target appeared:\n%s", joined)
	}
}

func TestRenderLegendWideAndNarrow(t *testing.T) {
	if got := wrapLegend(140); len(got) != 1 {
		t.Fatalf("wide legend lines = %d: %q", len(got), got)
	}
	if got := wrapLegend(40); len(got) < 2 {
		t.Fatalf("narrow legend should wrap: %q", got)
	}
	m := &Model{}
	m.ApplySnapshot(sampleStatus(), sampleTargets())
	lines := Render(m, 140, 24, false)
	found := false
	for _, line := range lines {
		if strings.Contains(line, "↑↓ select") {
			found = true
			if !strings.Contains(line, "q quit") {
				t.Fatalf("wide legend should be one line: %q", line)
			}
		}
	}
	if !found {
		t.Fatal("legend not rendered")
	}
}

func TestRenderUnresolvedAndColors(t *testing.T) {
	targets := []app.TargetView{{
		ID: "missing", Name: "missing", Locked: true,
		Addresses: []string{"missing.example"}, ResolvedIPs: []string{},
	}}
	m := &Model{}
	m.ApplySnapshot(app.Status{}, targets)
	lines := Render(m, 80, 12, true)
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "no resolved address") {
		t.Fatalf("unresolved marker missing:\n%s", joined)
	}
	if !strings.Contains(joined, "\x1b[") {
		t.Fatalf("color output missing ANSI styles:\n%q", joined)
	}
	plain := Render(m, 80, 12, false)
	if strings.Contains(strings.Join(plain, "\n"), "\x1b[") {
		t.Fatalf("non-color output contains ANSI:\n%q", plain)
	}
}
