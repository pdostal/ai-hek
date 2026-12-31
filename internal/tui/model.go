package tui

import (
	"strings"

	"github.com/pdostal/ai-hek/internal/app"
)

var durationOptions = []struct{ label, value string }{
	{"default", ""},
	{"15m", "15m"},
	{"1h", "1h"},
	{"4h", "4h"},
	{"24h", "24h"},
}

// Model is the interactive TUI state independent of terminal I/O.
type Model struct {
	Status      app.Status
	Targets     []app.TargetView
	Filter      string
	DurationIdx int
	Message     string
	MessageErr  bool
	Busy        bool

	selectedID string
}

// ApplySnapshot replaces live state while preserving filter, duration and the
// selected target when it is still visible.
func (m *Model) ApplySnapshot(status app.Status, targets []app.TargetView) {
	m.Status = status
	m.Targets = targets
	visible := m.Filtered()
	if len(visible) == 0 {
		m.selectedID = ""
		return
	}
	if m.SelectedIndex() < 0 {
		m.selectedID = visible[0].ID
	}
}

// Filtered returns targets matching the current case-insensitive filter.
func (m *Model) Filtered() []app.TargetView {
	q := strings.ToLower(strings.TrimSpace(m.Filter))
	if q == "" {
		return m.Targets
	}
	var out []app.TargetView
	for _, t := range m.Targets {
		fields := []string{
			t.ID, t.Name, t.Description,
			strings.Join(t.Addresses, " "),
			strings.Join(t.ResolvedIPs, " "),
			strings.Join(t.Ports, " "),
		}
		for _, field := range fields {
			if strings.Contains(strings.ToLower(field), q) {
				out = append(out, t)
				break
			}
		}
	}
	return out
}

// SelectedIndex returns the index of the selected target within Filtered.
func (m *Model) SelectedIndex() int {
	for i, t := range m.Filtered() {
		if t.ID == m.selectedID {
			return i
		}
	}
	return -1
}

// SelectedTarget returns the selected visible target.
func (m *Model) SelectedTarget() (app.TargetView, bool) {
	idx := m.SelectedIndex()
	if idx < 0 {
		return app.TargetView{}, false
	}
	return m.Filtered()[idx], true
}

// Move changes the selected target by delta within the visible list.
func (m *Model) Move(delta int) {
	visible := m.Filtered()
	if len(visible) == 0 {
		m.selectedID = ""
		return
	}
	idx := m.SelectedIndex()
	if idx < 0 {
		idx = 0
	} else {
		idx += delta
	}
	if idx < 0 {
		idx = 0
	}
	if idx >= len(visible) {
		idx = len(visible) - 1
	}
	m.selectedID = visible[idx].ID
}

func (m *Model) AppendFilter(r rune) {
	m.SetFilter(m.Filter + string(r))
}

// SetFilter updates the filter, keeping the selection when it still matches.
func (m *Model) SetFilter(filter string) {
	m.Filter = filter
	visible := m.Filtered()
	if len(visible) == 0 {
		m.selectedID = ""
		return
	}
	if m.SelectedIndex() < 0 {
		m.selectedID = visible[0].ID
	}
}

func (m *Model) BackspaceFilter() {
	r := []rune(m.Filter)
	if len(r) == 0 {
		return
	}
	m.SetFilter(string(r[:len(r)-1]))
}

func (m *Model) ClearFilter() {
	m.SetFilter("")
}

// CycleDuration moves through default/15m/1h/4h/24h with wrapping.
func (m *Model) CycleDuration(delta int) {
	n := len(durationOptions)
	m.DurationIdx = (m.DurationIdx + delta%n + n) % n
}

func (m *Model) DurationLabel() string {
	return durationOptions[m.DurationIdx].label
}

// DurationValue is empty for the default option so the API applies target or
// global defaults.
func (m *Model) DurationValue() string {
	return durationOptions[m.DurationIdx].value
}

func (m *Model) SetMessage(message string, isError bool) {
	m.Message = message
	m.MessageErr = isError
}
