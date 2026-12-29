package access

import (
	"fmt"
	"net/netip"
	"time"

	"github.com/pdostal/ai-hek/internal/config"
)

// Target is a configured, always-locked-by-default resource.
type Target struct {
	ID              string
	Name            string
	Description     string
	Static4         []netip.Prefix
	Static6         []netip.Prefix
	Hostnames       []string
	Ports           []config.Port
	DefaultDuration time.Duration
}

// Unrestricted reports whether the target has no port/protocol restriction.
func (t Target) Unrestricted() bool { return len(t.Ports) == 0 }

// Catalog is the immutable parsed target and network configuration.
type Catalog struct {
	Targets       []Target
	ByID          map[string]*Target
	Protected     config.NetSpec
	Allowed       config.NetSpec
	GlobalDefault time.Duration
}

// NewCatalog validates and converts config target definitions.
func NewCatalog(cfg config.Config) (*Catalog, error) {
	c := &Catalog{ByID: map[string]*Target{}, GlobalDefault: cfg.Access.DefaultDuration.Duration}
	var err error
	if c.Protected, err = config.ParseNetSpec(cfg.Network.ProtectedNetworks); err != nil {
		return nil, fmt.Errorf("protected networks: %w", err)
	}
	if c.Allowed, err = config.ParseNetSpec(cfg.Network.AllowedNetworks); err != nil {
		return nil, fmt.Errorf("allowed networks: %w", err)
	}
	for _, tc := range cfg.Targets {
		spec, err := config.ParseNetSpec(tc.Addresses)
		if err != nil {
			return nil, fmt.Errorf("target %q: %w", tc.Name, err)
		}
		ports, err := config.ParsePorts(tc.Ports)
		if err != nil {
			return nil, fmt.Errorf("target %q: %w", tc.Name, err)
		}
		t := Target{
			ID: config.TargetID(tc.Name), Name: tc.Name, Description: tc.Description,
			Hostnames: spec.Hostnames, Ports: ports, DefaultDuration: tc.Duration.Duration,
		}
		for _, p := range spec.Prefixes {
			if p.Addr().Is4() {
				t.Static4 = append(t.Static4, p)
			} else {
				t.Static6 = append(t.Static6, p)
			}
		}
		if _, dup := c.ByID[t.ID]; dup {
			return nil, fmt.Errorf("duplicate target id %q", t.ID)
		}
		c.Targets = append(c.Targets, t)
	}
	for i := range c.Targets {
		c.ByID[c.Targets[i].ID] = &c.Targets[i]
	}
	return c, nil
}

// DurationFor applies precedence: explicit operation duration, target default,
// then the global default.
func (c *Catalog) DurationFor(targetID string, explicit *time.Duration) (time.Duration, error) {
	t, ok := c.ByID[targetID]
	if !ok {
		return 0, fmt.Errorf("unknown target %q", targetID)
	}
	switch {
	case explicit != nil:
		if *explicit <= 0 {
			return 0, fmt.Errorf("duration must be positive")
		}
		return *explicit, nil
	case t.DefaultDuration > 0:
		return t.DefaultDuration, nil
	default:
		return c.GlobalDefault, nil
	}
}

// Hostnames returns all unique DNS names used by the configuration.
func (c *Catalog) Hostnames() []string {
	seen := map[string]bool{}
	var out []string
	add := func(names []string) {
		for _, n := range names {
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	add(c.Protected.Hostnames)
	add(c.Allowed.Hostnames)
	for _, t := range c.Targets {
		add(t.Hostnames)
	}
	return out
}

// TargetHostnames returns the names belonging to one target.
func (t Target) TargetHostnames() []string { return append([]string(nil), t.Hostnames...) }
