package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	DefaultPath          = "/etc/ai-hek/config.yaml"
	DefaultSlice         = "ai-hek-workload.slice"
	maxConfigBytes       = 1 << 20
	BackendAuto          = "auto"
	BackendNftables      = "nftables"
	BackendFirewalld     = "firewalld"
	ScopeUser            = "user"
	ScopeSystem          = "system"
	WorkloadTypeSystemd  = "systemd"
	DefaultSessionLength = 24 * time.Hour
)

var (
	hostnameLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	unitName      = regexp.MustCompile(`^[A-Za-z0-9_.@-]+\.(service|scope)$`)
	sliceName     = regexp.MustCompile(`^[A-Za-z0-9_.-]+\.slice$`)
	portSpec      = regexp.MustCompile(`^([0-9]{1,5})/(tcp|udp)$`)
)

type Config struct {
	Server   ServerConfig   `yaml:"server"`
	Auth     AuthConfig     `yaml:"auth"`
	Firewall FirewallConfig `yaml:"firewall"`
	Workload WorkloadConfig `yaml:"workload"`
	Network  NetworkConfig  `yaml:"network"`
	Access   AccessConfig   `yaml:"access"`
	DNS      DNSConfig      `yaml:"dns"`
	Targets  []TargetConfig `yaml:"targets"`
	Logging  LoggingConfig  `yaml:"logging"`
}

type ServerConfig struct {
	Listen          string `yaml:"listen"`
	ManagementPorts []int  `yaml:"management_ports"`
}

type AuthConfig struct {
	TokenFile       string   `yaml:"token_file"`
	SessionDuration Duration `yaml:"session_duration"`
}

type FirewallConfig struct {
	Backend string `yaml:"backend"`
}

type WorkloadConfig struct {
	Type  string `yaml:"type"`
	Unit  string `yaml:"unit"`
	Scope string `yaml:"scope"`
	User  string `yaml:"user"`
	Slice string `yaml:"slice"`
}

type NetworkConfig struct {
	InternetEnabled   bool     `yaml:"internet_enabled"`
	AllowDNS          bool     `yaml:"allow_dns"`
	AllowICMP         bool     `yaml:"allow_icmp"`
	ProtectedNetworks []string `yaml:"protected_networks"`
	AllowedNetworks   []string `yaml:"allowed_networks"`
}

type AccessConfig struct {
	DefaultDuration  Duration `yaml:"default_duration"`
	RestoreOnRestart bool     `yaml:"restore_on_restart"`
}

type DNSConfig struct {
	RefreshInterval Duration `yaml:"refresh_interval"`
	QueryTimeout    Duration `yaml:"query_timeout"`
	RespectTTL      bool     `yaml:"respect_ttl"`
	Resolvers       []string `yaml:"resolvers"`
}

type TargetConfig struct {
	Name        string   `yaml:"name"`
	Description string   `yaml:"description"`
	Addresses   []string `yaml:"addresses"`
	Ports       []string `yaml:"ports"`
	Duration    Duration `yaml:"duration"`
}

type LoggingConfig struct {
	Level string `yaml:"level"`
}

func Defaults() Config {
	return Config{
		Server:   ServerConfig{Listen: "127.0.0.1:8080"},
		Auth:     AuthConfig{SessionDuration: Duration{24 * time.Hour}},
		Firewall: FirewallConfig{Backend: BackendAuto},
		Workload: WorkloadConfig{Type: WorkloadTypeSystemd, Scope: ScopeUser, Slice: DefaultSlice},
		Network: NetworkConfig{
			InternetEnabled: true,
			AllowDNS:        true,
			AllowICMP:       true,
			ProtectedNetworks: []string{
				"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
				"169.254.0.0/16", "127.0.0.0/8", "fc00::/7", "fe80::/10", "::1/128",
			},
		},
		Access:  AccessConfig{DefaultDuration: Duration{24 * time.Hour}},
		DNS:     DNSConfig{RefreshInterval: Duration{60 * time.Second}, QueryTimeout: Duration{5 * time.Second}, RespectTTL: true},
		Logging: LoggingConfig{Level: "info"},
	}
}

// Path resolves the configuration path from AI_HEK_CONFIG or the given flag value.
func Path(flagValue string) string {
	if p := os.Getenv("AI_HEK_CONFIG"); p != "" {
		return p
	}
	if flagValue != "" {
		return flagValue
	}
	return DefaultPath
}

func Load(path string) (Config, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return Config{}, fmt.Errorf("read config: %w", err)
	}
	cfg, err := Parse(data)
	if err != nil {
		return Config{}, err
	}
	if v := os.Getenv("AI_HEK_LISTEN"); v != "" {
		cfg.Server.Listen = v
	}
	if v := os.Getenv("AI_HEK_LOG_LEVEL"); v != "" {
		cfg.Logging.Level = strings.ToLower(v)
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Parse strictly decodes YAML into defaults and validates it.
func Parse(data []byte) (Config, error) {
	if len(data) > maxConfigBytes {
		return Config{}, fmt.Errorf("config exceeds %d bytes", maxConfigBytes)
	}
	cfg := Defaults()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return Config{}, fmt.Errorf("config is empty")
		}
		return Config{}, fmt.Errorf("parse config: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return Config{}, fmt.Errorf("config contains multiple YAML documents")
		}
		return Config{}, fmt.Errorf("parse config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (c Config) Validate() error {
	var errs []string
	add := func(format string, args ...any) { errs = append(errs, fmt.Sprintf(format, args...)) }

	if host, port, err := net.SplitHostPort(c.Server.Listen); err != nil || port == "" {
		add("server.listen must be host:port, got %q", c.Server.Listen)
	} else if _, err := parsePort(port); err != nil {
		add("server.listen: %v", err)
	} else if host != "" && net.ParseIP(host) == nil && !validHostname(strings.ToLower(host)) {
		add("server.listen has invalid host %q", host)
	}
	seenMgmt := map[int]bool{}
	for _, p := range c.Server.ManagementPorts {
		if p < 1 || p > 65535 {
			add("server.management_ports contains invalid port %d", p)
		}
		if seenMgmt[p] {
			add("server.management_ports contains duplicate port %d", p)
		}
		seenMgmt[p] = true
	}

	switch c.Firewall.Backend {
	case BackendAuto, BackendNftables, BackendFirewalld:
	default:
		add("firewall.backend must be auto, nftables or firewalld")
	}

	if c.Workload.Type != WorkloadTypeSystemd {
		add("workload.type must be systemd")
	}
	if !unitName.MatchString(c.Workload.Unit) {
		add("workload.unit %q is not a valid systemd unit name", c.Workload.Unit)
	}
	if c.Workload.Scope != ScopeUser && c.Workload.Scope != ScopeSystem {
		add("workload.scope must be user or system")
	}
	if c.Workload.Scope == ScopeUser && c.Workload.User == "" {
		add("workload.user is required for user scope")
	}
	if c.Workload.User != "" && strings.ContainsAny(c.Workload.User, "/:\x00") {
		add("workload.user contains invalid characters")
	}
	if !sliceName.MatchString(c.Workload.Slice) {
		add("workload.slice must be a simple slice name ending in .slice")
	}

	if c.Auth.SessionDuration.Duration <= 0 {
		add("auth.session_duration must be positive")
	}
	if c.Access.DefaultDuration.Duration <= 0 {
		add("access.default_duration must be positive")
	}
	if c.Access.RestoreOnRestart {
		add("access.restore_on_restart=true is not supported; temporary grants never survive restart")
	}
	if c.DNS.RefreshInterval.Duration <= 0 {
		add("dns.refresh_interval must be positive")
	}
	if c.DNS.QueryTimeout.Duration <= 0 {
		add("dns.query_timeout must be positive")
	}
	if c.DNS.QueryTimeout.Duration > c.DNS.RefreshInterval.Duration {
		add("dns.query_timeout must not exceed dns.refresh_interval")
	}
	for _, r := range c.DNS.Resolvers {
		if net.ParseIP(r) == nil {
			add("dns.resolvers entry %q is not an IP address", r)
		}
	}
	switch c.Logging.Level {
	case "debug", "info", "warn", "error":
	default:
		add("logging.level must be debug, info, warn or error")
	}

	protected, err := ParseNetSpec(c.Network.ProtectedNetworks)
	if err != nil {
		add("network.protected_networks: %v", err)
	}
	allowed, err := ParseNetSpec(c.Network.AllowedNetworks)
	if err != nil {
		add("network.allowed_networks: %v", err)
	}

	ids := map[string]string{}
	for i, t := range c.Targets {
		label := fmt.Sprintf("targets[%d]", i)
		if strings.TrimSpace(t.Name) == "" {
			add("%s.name is required", label)
			continue
		}
		id := TargetID(t.Name)
		if id == "" {
			add("%s.name %q does not produce a usable id", label, t.Name)
		} else if prev, ok := ids[id]; ok {
			add("target id %q from %q collides with %q", id, t.Name, prev)
		} else {
			ids[id] = t.Name
		}
		if len(t.Addresses) == 0 {
			add("%s.addresses must not be empty", label)
		}
		spec, err := ParseNetSpec(t.Addresses)
		if err != nil {
			add("%s.addresses: %v", label, err)
		} else if err == nil && protected.Overlaps(spec) {
			add("%s.addresses overlaps network.protected_networks; protected networks use allowed_networks for exceptions", label)
		}
		if _, err := ParsePorts(t.Ports); err != nil {
			add("%s.ports: %v", label, err)
		}
		if t.Duration.Duration < 0 {
			add("%s.duration must be positive when set", label)
		}
		for _, p := range spec.Prefixes {
			for _, a := range allowed.Prefixes {
				if p.Overlaps(a) {
					add("%s.addresses overlaps network.allowed_networks (%s); targets are always locked unless explicitly unlocked", label, a)
				}
			}
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("invalid configuration: %s", strings.Join(errs, "; "))
	}
	return nil
}

// ListenPort returns the numeric port from server.listen.
func (c Config) ListenPort() uint16 {
	_, port, err := net.SplitHostPort(c.Server.Listen)
	if err != nil {
		return 0
	}
	p, _ := parsePort(port)
	return p
}

func parsePort(s string) (uint16, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return uint16(n), nil
}

func validHostname(name string) bool {
	name = strings.TrimSuffix(name, ".")
	if name == "" || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if !hostnameLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// NetSpec is a parsed set of static prefixes and DNS names.
type NetSpec struct {
	Prefixes  []netip.Prefix
	Hostnames []string
}

func (n NetSpec) Overlaps(o NetSpec) bool {
	for _, a := range n.Prefixes {
		for _, b := range o.Prefixes {
			if a.Overlaps(b) {
				return true
			}
		}
	}
	return false
}

// ParseNetSpec parses IPs, CIDR prefixes and hostnames, deduplicating entries.
func ParseNetSpec(values []string) (NetSpec, error) {
	var out NetSpec
	seenP, seenH := map[netip.Prefix]bool{}, map[string]bool{}
	for i, raw := range values {
		v := strings.TrimSpace(raw)
		if v == "" {
			return NetSpec{}, fmt.Errorf("entry %d is empty", i)
		}
		if p, err := parsePrefix(v); err == nil {
			if !seenP[p] {
				seenP[p] = true
				out.Prefixes = append(out.Prefixes, p)
			}
			continue
		}
		h := strings.ToLower(strings.TrimSuffix(v, "."))
		if !validHostname(h) {
			return NetSpec{}, fmt.Errorf("entry %q is neither an IP/CIDR nor a hostname", raw)
		}
		if !seenH[h] {
			seenH[h] = true
			out.Hostnames = append(out.Hostnames, h)
		}
	}
	return out, nil
}

// ParsePrefix parses a single IP or CIDR into a canonical prefix.
func ParsePrefix(raw string) (netip.Prefix, error) {
	v := strings.TrimSpace(raw)
	if strings.Contains(v, "%") {
		return netip.Prefix{}, fmt.Errorf("scoped address %q is not supported", raw)
	}
	if p, err := parsePrefix(v); err == nil {
		return p, nil
	}
	return netip.Prefix{}, fmt.Errorf("%q is not an IP address or CIDR prefix", raw)
}

func parsePrefix(v string) (netip.Prefix, error) {
	if strings.Contains(v, "/") {
		p, err := netip.ParsePrefix(v)
		if err != nil || p.Addr().Zone() != "" || p.Addr().Is4In6() {
			return netip.Prefix{}, fmt.Errorf("invalid prefix")
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(v)
	if err != nil || a.Zone() != "" || a.Is4In6() {
		return netip.Prefix{}, fmt.Errorf("invalid address")
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// Port is a protocol/port restriction on a target.
type Port struct {
	Proto string // tcp or udp
	Port  uint16
}

func (p Port) String() string { return fmt.Sprintf("%d/%s", p.Port, p.Proto) }

// ParsePorts parses entries like 22/tcp or 53/udp, rejecting duplicates.
func ParsePorts(values []string) ([]Port, error) {
	seen := map[Port]bool{}
	var out []Port
	for _, raw := range values {
		m := portSpec.FindStringSubmatch(strings.TrimSpace(raw))
		if m == nil {
			return nil, fmt.Errorf("invalid port %q (use port/tcp or port/udp)", raw)
		}
		proto := m[2]
		n, err := strconv.Atoi(m[1])
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("invalid port %q", raw)
		}
		p := Port{Proto: proto, Port: uint16(n)}
		if seen[p] {
			return nil, fmt.Errorf("duplicate port %q", raw)
		}
		seen[p] = true
		out = append(out, p)
	}
	return out, nil
}

// TargetID turns a display name into a stable lowercase API identifier.
func TargetID(name string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			lastDash = false
		default:
			if b.Len() > 0 && !lastDash {
				b.WriteByte('-')
				lastDash = true
			}
		}
	}
	return strings.Trim(b.String(), "-")
}
