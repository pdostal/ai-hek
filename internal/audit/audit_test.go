package audit

import (
	"testing"
	"time"
)

func TestBoundedRingNewestFirst(t *testing.T) {
	l := New(3)
	base := time.Unix(100, 0)
	for i := 0; i < 5; i++ {
		l.Add(Event{Time: base.Add(time.Duration(i) * time.Second), Type: "test", Message: string(rune('a' + i))})
	}
	got := l.List(10)
	if len(got) != 3 {
		t.Fatalf("len=%d", len(got))
	}
	if got[0].Message != "e" || got[1].Message != "d" || got[2].Message != "c" {
		t.Fatalf("order wrong: %+v", got)
	}
	if got := l.List(1); len(got) != 1 || got[0].Message != "e" {
		t.Fatalf("limit wrong: %+v", got)
	}
}
