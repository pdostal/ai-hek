package app

import (
	"time"

	"github.com/pdostal/ai-hek/internal/audit"
	"github.com/pdostal/ai-hek/internal/dns"
)

// TargetView is the API/UI representation of a target and its live grant.
type TargetView struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	Description      string         `json:"description,omitempty"`
	Locked           bool           `json:"locked"`
	DefaultDuration  string         `json:"default_duration"`
	Ports            []string       `json:"ports"`
	Addresses        []string       `json:"addresses"`
	ResolvedIPs      []string       `json:"resolved_ips"`
	DNS              []dns.Snapshot `json:"dns"`
	GrantExpiresAt   *time.Time     `json:"grant_expires_at,omitempty"`
	RemainingSeconds int64          `json:"remaining_seconds"`
	Remaining        string         `json:"remaining,omitempty"`
}

// InternetView is the internet switch state and whether it is actually effective.
type InternetView struct {
	Enabled       bool   `json:"enabled"`
	Default       bool   `json:"default"`
	Effective     bool   `json:"effective"`
	Blocked       bool   `json:"blocked"`
	BlockedReason string `json:"blocked_reason,omitempty"`
}

// WorkloadView describes the cgroup match target.
type WorkloadView struct {
	Scope       string `json:"scope"`
	User        string `json:"user,omitempty"`
	Unit        string `json:"unit"`
	Slice       string `json:"slice"`
	AnchorPath  string `json:"anchor_cgroup,omitempty"`
	UnitPath    string `json:"unit_cgroup,omitempty"`
	CgroupLevel int    `json:"cgroup_level,omitempty"`
	AnchorOK    bool   `json:"anchor_ok"`
	InSlice     bool   `json:"unit_in_slice"`
}

// FirewallView reports actual kernel state.
type FirewallView struct {
	Backend string `json:"backend"`
	Table   string `json:"table"`
	TableOK bool   `json:"table_present"`
	Error   string `json:"error,omitempty"`
	Managed bool   `json:"managed_by_us"`
}

// Status is the enforcement status returned by GET /api/v1/status.
type Status struct {
	Ready         bool           `json:"ready"`
	ReadyReason   string         `json:"ready_reason,omitempty"`
	ServerTime    time.Time      `json:"server_time"`
	LastAppliedAt *time.Time     `json:"last_applied_at,omitempty"`
	DefaultAccess string         `json:"default_duration"`
	Internet      InternetView   `json:"internet"`
	Workload      WorkloadView   `json:"workload"`
	Firewall      FirewallView   `json:"firewall"`
	DNS           []dns.Snapshot `json:"dns"`
}

// EventsResponse wraps audit events.
type EventsResponse struct {
	Events []audit.Event `json:"events"`
}

// ReloadResult summarizes a successful live configuration reload.
type ReloadResult struct {
	Targets         int    `json:"targets"`
	Hostnames       int    `json:"hostnames"`
	DefaultDuration string `json:"default_duration"`
}
