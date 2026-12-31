package tui

import (
	"testing"

	"github.com/pdostal/ai-hek/internal/app"
)

func sampleTargets() []app.TargetView {
	return []app.TargetView{
		{ID: "podhouse", Name: "podhouse", Locked: true, Addresses: []string{"192.0.2.14/32"}, ResolvedIPs: []string{"192.0.2.14/32"}, Ports: []string{}},
		{ID: "crossroad", Name: "crossroad", Description: "web services", Locked: false, RemainingSeconds: 3600, Addresses: []string{"crossroad.example"}, ResolvedIPs: []string{"198.51.100.3"}, Ports: []string{"443/tcp"}},
		{ID: "build", Name: "build", Locked: true, Addresses: []string{"203.0.113.7/32"}, ResolvedIPs: []string{"203.0.113.7/32"}, Ports: []string{"22/tcp", "443/tcp"}},
	}
}

func TestModelFilterAndSelection(t *testing.T) {
	m := &Model{}
	m.ApplySnapshot(app.Status{}, sampleTargets())
	if idx := m.SelectedIndex(); idx != 0 {
		t.Fatalf("initial selection = %d, want 0", idx)
	}

	cases := map[string]string{
		"cross":       "crossroad",
		"198.51":      "crossroad",
		"443/tcp":     "crossroad", // first matching in list order
		"web":         "crossroad",
		"203.0.113.7": "build",
	}
	for filter, want := range cases {
		m.ClearFilter()
		m.SetFilter(filter)
		selected, ok := m.SelectedTarget()
		if !ok || selected.ID != want {
			t.Fatalf("filter %q selected %q (ok=%v), want %q", filter, selected.ID, ok, want)
		}
	}

	m.SetFilter("no-such-target")
	if _, ok := m.SelectedTarget(); ok {
		t.Fatal("selection should be empty when nothing matches")
	}
	m.ClearFilter()
	if selected, ok := m.SelectedTarget(); !ok || selected.ID != "podhouse" {
		t.Fatalf("clear filter recovered selection %q ok=%v", selected.ID, ok)
	}

	m.Move(1)
	if selected, _ := m.SelectedTarget(); selected.ID != "crossroad" {
		t.Fatalf("down selected %q", selected.ID)
	}
	m.Move(100)
	if selected, _ := m.SelectedTarget(); selected.ID != "build" {
		t.Fatalf("clamped down selected %q", selected.ID)
	}
	m.Move(-100)
	if selected, _ := m.SelectedTarget(); selected.ID != "podhouse" {
		t.Fatalf("clamped up selected %q", selected.ID)
	}

	m.SetFilter("build")
	m.BackspaceFilter()
	if m.Filter != "buil" {
		t.Fatalf("backspace filter = %q", m.Filter)
	}
	m.AppendFilter('d')
	if m.Filter != "build" {
		t.Fatalf("append filter = %q", m.Filter)
	}
}

func TestModelApplySnapshotPreservesSelection(t *testing.T) {
	m := &Model{}
	m.ApplySnapshot(app.Status{}, sampleTargets())
	m.Move(1) // crossroad
	updated := sampleTargets()
	updated[1].Locked = true
	m.ApplySnapshot(app.Status{Ready: true}, updated)
	if selected, _ := m.SelectedTarget(); selected.ID != "crossroad" || !selected.Locked {
		t.Fatalf("snapshot lost selection/state: %+v", selected)
	}

	m.ApplySnapshot(app.Status{}, sampleTargets()[:1])
	if len(m.Filtered()) != 1 || m.SelectedIndex() != 0 {
		t.Fatalf("removed selected target did not fall back: idx=%d", m.SelectedIndex())
	}
}

func TestModelDurationCycle(t *testing.T) {
	m := &Model{}
	if m.DurationLabel() != "default" || m.DurationValue() != "" {
		t.Fatalf("initial duration = %q/%q", m.DurationLabel(), m.DurationValue())
	}
	m.CycleDuration(1)
	if m.DurationLabel() != "15m" || m.DurationValue() != "15m" {
		t.Fatalf("next duration = %q/%q", m.DurationLabel(), m.DurationValue())
	}
	m.CycleDuration(-1)
	if m.DurationLabel() != "default" || m.DurationValue() != "" {
		t.Fatalf("previous duration = %q/%q", m.DurationLabel(), m.DurationValue())
	}
	m.CycleDuration(-1)
	if m.DurationLabel() != "24h" || m.DurationValue() != "24h" {
		t.Fatalf("wrapped duration = %q/%q", m.DurationLabel(), m.DurationValue())
	}
}
