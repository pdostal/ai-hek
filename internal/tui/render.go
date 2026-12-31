package tui

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/pdostal/ai-hek/internal/app"
)

var legendHints = []string{
	"↑↓ select", "type filter", "←→ duration", "space lock/unlock",
	"Ctrl+T Internet", "Ctrl+L Lock all", "q quit",
}

type renderer struct{ color bool }

func (r renderer) sgr(code, text string) string {
	if !r.color || text == "" {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func truncateANSI(s string, width int) string {
	if width <= 0 {
		return ""
	}
	var b strings.Builder
	visible := 0
	truncated := false
	for i := 0; i < len(s); {
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			j := i + 2
			for j < len(s) {
				if s[j] >= '@' && s[j] <= '~' {
					j++
					break
				}
				j++
			}
			b.WriteString(s[i:j])
			i = j
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			i++
			continue
		}
		if visible >= width {
			truncated = true
			break
		}
		b.WriteRune(r)
		visible++
		i += size
	}
	if truncated && strings.ContainsRune(s, 0x1b) {
		b.WriteString("\x1b[0m")
	}
	return b.String()
}

func padRightPlain(s string, width int) string {
	if width <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) > width {
		r = r[:width]
	}
	out := string(r)
	if len(r) < width {
		out += strings.Repeat(" ", width-len(r))
	}
	return out
}

func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func wrapLegend(width int) []string {
	if width < 1 {
		width = 1
	}
	var lines []string
	cur := ""
	for _, hint := range legendHints {
		add := hint
		if cur != "" {
			add = " · " + hint
		}
		if cur != "" && utf8.RuneCountInString(cur)+utf8.RuneCountInString(add) > width {
			lines = append(lines, cur)
			cur = hint
		} else {
			cur += add
		}
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	return lines
}

func remainingText(seconds int64) string {
	if seconds <= 0 {
		return "0s"
	}
	d := seconds / 86400
	h := (seconds % 86400) / 3600
	m := (seconds % 3600) / 60
	s := seconds % 60
	switch {
	case d > 0:
		if h > 0 {
			return fmt.Sprintf("%dd %dh", d, h)
		}
		return fmt.Sprintf("%dd", d)
	case h > 0:
		if m > 0 {
			return fmt.Sprintf("%dh %dm", h, m)
		}
		return fmt.Sprintf("%dh", h)
	case m > 0:
		if s > 0 {
			return fmt.Sprintf("%dm %ds", m, s)
		}
		return fmt.Sprintf("%dm", m)
	default:
		return fmt.Sprintf("%ds", s)
	}
}

func statusLine(m *Model, r renderer) string {
	var b strings.Builder
	b.WriteString("AI Hek · ")
	if m.Status.Ready {
		b.WriteString(r.sgr("1;32", "Ready"))
	} else {
		b.WriteString(r.sgr("1;31", "Not ready"))
		if m.Status.ReadyReason != "" {
			b.WriteString(" (" + m.Status.ReadyReason + ")")
		}
	}
	backend := m.Status.Firewall.Backend
	if backend == "" || backend == "auto" {
		backend = "nftables"
	}
	b.WriteString(" · Firewall: ")
	b.WriteString(r.sgr("1", backend))
	unit := strings.TrimSuffix(m.Status.Workload.Unit, ".service")
	if unit == "" {
		unit = "workload"
	}
	b.WriteString(" · Container: ")
	b.WriteString(r.sgr("1", unit))
	if m.Status.Workload.InSlice {
		b.WriteString(" running")
	} else {
		b.WriteString(" not running")
	}
	internet := "off"
	if m.Status.Internet.Enabled {
		internet = "on"
		if !m.Status.Internet.Effective {
			internet = "on (blocked)"
		}
	}
	b.WriteString(" · Internet: " + internet)
	return b.String()
}

func targetRow(t app.TargetView, selected bool, nameW, stateW, addrW, portsW int, r renderer) string {
	marker := "  "
	if selected {
		marker = "> "
	}
	name := padRightPlain(t.Name, nameW)
	statePlain := "locked"
	if !t.Locked {
		statePlain = "unlocked " + remainingText(t.RemainingSeconds)
	}
	state := padRightPlain(statePlain, stateW)
	addrPlain := strings.Join(t.ResolvedIPs, ", ")
	if addrPlain == "" {
		addrPlain = "no resolved address"
	}
	addr := padRightPlain(addrPlain, addrW)
	portsPlain := strings.Join(t.Ports, ", ")
	if portsPlain == "" {
		portsPlain = "all ports"
	}
	ports := padRightPlain(portsPlain, portsW)
	if selected {
		line := marker + name + "  " + state + "  " + addr + "  " + ports
		line = strings.TrimRight(line, " ")
		return r.sgr("7", line)
	}
	stateStyled := state
	if t.Locked {
		stateStyled = r.sgr("33", state)
	} else {
		stateStyled = r.sgr("32", state)
	}
	addrStyled := addr
	if len(t.ResolvedIPs) == 0 {
		addrStyled = r.sgr("33", addr)
	}
	return strings.TrimRight(marker+name+"  "+stateStyled+"  "+addrStyled+"  "+ports, " ")
}

// Render builds the complete TUI frame as ANSI-styled lines.
func Render(m *Model, width, height int, color bool) []string {
	if width < 1 {
		width = 1
	}
	if height < 1 {
		height = 1
	}
	r := renderer{color: color}
	lines := []string{
		statusLine(m, r),
		"Duration: " + m.DurationLabel(),
		"Filter: " + m.Filter + "_",
	}
	legend := wrapLegend(width)
	msgLines := 0
	if m.Message != "" {
		msgLines = 1
	}
	avail := height - len(lines) - len(legend) - msgLines
	if avail < 1 {
		avail = 1
	}
	visible := m.Filtered()
	selectedIdx := m.SelectedIndex()
	if selectedIdx < 0 && len(visible) > 0 {
		selectedIdx = 0
	}
	start := 0
	if selectedIdx >= avail {
		start = selectedIdx - avail + 1
	}
	if start < 0 {
		start = 0
	}
	if len(visible) == 0 {
		if len(m.Targets) == 0 {
			lines = append(lines, "  no targets configured")
		} else {
			lines = append(lines, "  no matching targets")
		}
	} else {
		end := start + avail
		if end > len(visible) {
			end = len(visible)
		}
		markerW := 2
		usable := width - markerW - 6
		if usable < 24 {
			usable = 24
		}
		nameW := clamp(usable/5, 8, 24)
		stateW := clamp(usable/4, 12, 24)
		addrW := clamp(usable/3, 12, 32)
		portsW := usable - nameW - stateW - addrW
		if portsW < 6 {
			portsW = 6
		}
		for i := start; i < end; i++ {
			lines = append(lines, targetRow(visible[i], i == selectedIdx, nameW, stateW, addrW, portsW, r))
		}
	}
	if m.Message != "" {
		msg := m.Message
		if m.MessageErr {
			msg = r.sgr("1;31", msg)
		}
		lines = append(lines, msg)
	}
	lines = append(lines, legend...)
	for i := range lines {
		lines[i] = truncateANSI(lines[i], width)
	}
	if len(lines) > height {
		lines = lines[:height]
	}
	return lines
}
