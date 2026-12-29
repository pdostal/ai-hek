package audit

import (
	"sync"
	"time"
)

const DefaultCapacity = 500

// Event is one audit record kept in memory only.
type Event struct {
	Time     time.Time `json:"time"`
	Type     string    `json:"type"`
	Severity string    `json:"severity"`
	Target   string    `json:"target,omitempty"`
	Duration string    `json:"duration,omitempty"`
	Actor    string    `json:"actor,omitempty"`
	Message  string    `json:"message"`
}

// Log is a bounded in-memory ring buffer of events, newest first on read.
type Log struct {
	mu       sync.Mutex
	capacity int
	next     int
	full     bool
	events   []Event
}

func New(capacity int) *Log {
	if capacity <= 0 {
		capacity = DefaultCapacity
	}
	return &Log{capacity: capacity, events: make([]Event, capacity)}
}

func (l *Log) Add(e Event) {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	if e.Severity == "" {
		e.Severity = "info"
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events[l.next] = e
	l.next = (l.next + 1) % l.capacity
	if l.next == 0 {
		l.full = true
	}
}

// List returns up to limit events, newest first.
func (l *Log) List(limit int) []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := l.next
	if l.full {
		n = l.capacity
	}
	if limit <= 0 || limit > n {
		limit = n
	}
	out := make([]Event, 0, limit)
	for i := 0; i < limit; i++ {
		idx := (l.next - 1 - i + l.capacity) % l.capacity
		out = append(out, l.events[idx])
	}
	return out
}
