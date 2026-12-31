package tui

import "testing"

func TestParseKeys(t *testing.T) {
	events := parseKeys([]byte("\x1b[A\x1b[B\x1b[C\x1b[D\x1b[5~\x1b[6~ \x7fx"))
	want := []keyKind{keyUp, keyDown, keyRight, keyLeft, keyPageUp, keyPageDown, keySpace, keyBackspace, keyRune}
	if len(events) != len(want) {
		t.Fatalf("events = %+v", events)
	}
	for i, kind := range want {
		if events[i].kind != kind {
			t.Fatalf("event %d = %v, want %v", i, events[i].kind, kind)
		}
	}
	if events[len(events)-1].r != 'x' {
		t.Fatalf("rune = %q", events[len(events)-1].r)
	}

	controls := parseKeys([]byte{0x03, 0x14, 0x0c, 0x1b})
	if len(controls) != 4 || controls[0].kind != keyCtrlC || controls[1].kind != keyCtrlT || controls[2].kind != keyCtrlL || controls[3].kind != keyEsc {
		t.Fatalf("control events = %+v", controls)
	}

	var p keyParser
	if got := p.feed([]byte("\x1b[")); len(got) != 0 {
		t.Fatalf("incomplete sequence produced %+v", got)
	}
	if got := p.feed([]byte("A")); len(got) != 1 || got[0].kind != keyUp {
		t.Fatalf("split sequence = %+v", got)
	}
}
