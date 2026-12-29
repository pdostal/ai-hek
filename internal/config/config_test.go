package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const baseYAML = `
server:
  listen: "127.0.0.1:8080"
auth:
  token_file: "/etc/ai-hek/token"
  session_duration: 24h
firewall:
  backend: auto
workload:
  type: systemd
  unit: workload.service
  scope: user
  user: workload
network:
  internet_enabled: true
  allow_dns: true
  allow_icmp: true
  protected_networks:
    - 10.0.0.0/8
    - 127.0.0.0/8
    - "::1/128"
  allowed_networks: []
access:
  default_duration: 24h
  restore_on_restart: false
dns:
  refresh_interval: 60s
  query_timeout: 5s
  respect_ttl: true
targets:
  - name: api
    addresses:
      - api.example.net
    duration: 1h
  - name: admin
    addresses:
      - admin.example.net
  - name: build
    addresses:
      - build.internal.example
    ports:
      - 22/tcp
      - 443/tcp
  - name: subnet
    addresses:
      - 192.0.2.0/26
logging:
  level: info
`

func TestParseBaseConfig(t *testing.T) {
	cfg, err := Parse([]byte(baseYAML))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Workload.Slice != DefaultSlice || cfg.Firewall.Backend != BackendAuto {
		t.Fatalf("defaults not applied: %+v", cfg.Workload)
	}
	if cfg.Access.DefaultDuration.Duration != 24*time.Hour || cfg.Targets[0].Duration.Duration != time.Hour {
		t.Fatalf("durations wrong")
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("double validation failed: %v", err)
	}
}

func TestParseRejectsUnknownFieldAndBadTypes(t *testing.T) {
	cases := []string{
		"server:\n  listen: 127.0.0.1:8080\n  bogus: true\n",
		"targets:\n  - name: x\n    addresses: [192.0.2.1]\n    ports: [22]\n",
		"access:\n  restore_on_restart: true\n",
		"workload:\n  type: systemd\n  unit: bad unit\n  scope: user\n  user: x\n",
		"network:\n  protected_networks: [not a host]\n",
		"targets:\n  - name: x\n    addresses: [192.0.2.1]\n  - name: x\n    addresses: [192.0.2.2]\n",
		"access:\n  default_duration: 0s\n",
		"dns:\n  refresh_interval: 2s\n  query_timeout: 5s\n",
		"---\n{}\n---\n{}\n",
		"auth:\n  session_file: relative/path\n",
		"",
	}
	for i, in := range cases {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("case %d: expected error", i)
		}
	}
}

func TestParseAllowsTargetsInsideProtectedAndAllowedNetworks(t *testing.T) {
	insideBoth := strings.Replace(baseYAML, "      - 192.0.2.0/26", "      - 10.99.0.5/32", 1)
	insideBoth = strings.Replace(insideBoth, "  allowed_networks: []", "  allowed_networks: [10.99.0.0/24]", 1)
	if _, err := Parse([]byte(insideBoth)); err != nil {
		t.Fatalf("target inside protected and allowed networks must be accepted: %v", err)
	}
	insideProtected := strings.Replace(baseYAML, "      - 192.0.2.0/26", "      - 10.1.2.0/24", 1)
	if _, err := Parse([]byte(insideProtected)); err != nil {
		t.Fatalf("target inside protected network must be accepted: %v", err)
	}
}

func TestDurationParser(t *testing.T) {
	cases := map[string]time.Duration{
		"15m":      15 * time.Minute,
		"1h":       time.Hour,
		"24h":      24 * time.Hour,
		"48h":      48 * time.Hour,
		"7d":       7 * 24 * time.Hour,
		"1d12h30m": 36*time.Hour + 30*time.Minute,
		"1.5h":     90 * time.Minute,
		"90s":      90 * time.Second,
	}
	for in, want := range cases {
		got, err := ParseDuration(in)
		if err != nil || got != want {
			t.Errorf("ParseDuration(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "0s", "-1h", "1w", "1h extra", "h", "1H"} {
		if _, err := ParseDuration(bad); err == nil {
			t.Errorf("ParseDuration(%q) should fail", bad)
		}
	}
}

func TestNetSpecAndPorts(t *testing.T) {
	spec, err := ParseNetSpec([]string{"192.0.2.5", "192.0.2.5/32", "192.0.2.0/24", "2001:db8::/32", "API.Example.NET."})
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Prefixes) != 3 || len(spec.Hostnames) != 1 || spec.Hostnames[0] != "api.example.net" {
		t.Fatalf("unexpected spec: %+v", spec)
	}
	ports, err := ParsePorts([]string{"22/tcp", "53/udp"})
	if err != nil || len(ports) != 2 {
		t.Fatalf("ports: %+v %v", ports, err)
	}
	if _, err := ParsePorts([]string{"22/tcp", "22/tcp"}); err == nil {
		t.Fatal("duplicate port accepted")
	}
	for _, bad := range []string{"22", "0/tcp", "70000/udp", "22/icmp"} {
		if _, err := ParsePorts([]string{bad}); err == nil {
			t.Errorf("port %q accepted", bad)
		}
	}
}

func TestEnvOverridesAndLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(baseYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AI_HEK_LISTEN", "127.0.0.1:9090")
	t.Setenv("AI_HEK_LOG_LEVEL", "debug")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Listen != "127.0.0.1:9090" || cfg.Logging.Level != "debug" || cfg.ListenPort() != 9090 {
		t.Fatalf("env override failed: %+v %+v", cfg.Server, cfg.Logging)
	}
}
