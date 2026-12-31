package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pdostal/ai-hek/internal/access"
	"github.com/pdostal/ai-hek/internal/auth"
	"github.com/pdostal/ai-hek/internal/config"
	"github.com/pdostal/ai-hek/internal/dns"
	"github.com/pdostal/ai-hek/internal/firewall"
	"github.com/pdostal/ai-hek/internal/workload"
)

type doctorCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok, warn, fail
	Detail string `json:"detail"`
}

type doctorReport struct {
	OK     bool          `json:"ok"`
	Checks []doctorCheck `json:"checks"`
}

func (r *doctorReport) add(name, status, detail string) {
	r.Checks = append(r.Checks, doctorCheck{Name: name, Status: status, Detail: detail})
}

func cmdDoctor(args []string) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "configuration file")
	jsonOut := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rep := &doctorReport{OK: true}
	fail := func(name, detail string) { rep.OK = false; rep.add(name, "fail", detail) }
	warn := func(name, detail string) { rep.add(name, "warn", detail) }
	ok := func(name, detail string) { rep.add(name, "ok", detail) }

	path := config.Path(*cfgPath)
	cfg, err := config.Load(path)
	if err != nil {
		fail("config", err.Error())
		printDoctor(rep, *jsonOut)
		return 1
	}
	ok("config", path+" loaded and validated")

	if _, src, err := auth.ResolveToken(cfg.Auth.TokenFile, os.Getenv); err != nil {
		fail("token", err.Error())
	} else {
		ok("token", "configured via "+src+" (value not displayed)")
	}

	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		fail("cgroup-v2", "unified cgroup v2 hierarchy not detected at /sys/fs/cgroup")
	} else {
		ok("cgroup-v2", "unified hierarchy present")
	}
	if capName, err := capEff(); err != nil {
		warn("capabilities", "cannot read effective capabilities: "+err.Error())
	} else if capName&(1<<12) == 0 {
		warn("capabilities", "CAP_NET_ADMIN is not effective in this process; live nftables checks need root or that capability")
	} else {
		ok("capabilities", "CAP_NET_ADMIN is effective")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	nft := &firewall.Nft{}
	if err := nft.Available(ctx); err != nil {
		fail("nftables", err.Error())
	} else {
		ok("nftables", "nft binary available")
	}

	fwState := "inactive or unavailable"
	if out, err := exec.CommandContext(ctx, "systemctl", "is-active", "firewalld").Output(); err == nil || strings.TrimSpace(string(out)) == "active" {
		fwState = strings.TrimSpace(string(out))
	}
	if fwState == "active" {
		ok("firewalld", "active; ai-hek will use its own inet ai_hek table alongside inet firewalld (configured backend: "+cfg.Firewall.Backend+")")
	} else {
		ok("firewalld", "not active ("+fwState+"); ai-hek manages inet ai_hek directly")
	}
	if out, _ := exec.CommandContext(ctx, "systemctl", "is-active", "nftables.service").Output(); strings.TrimSpace(string(out)) == "active" && fwState == "active" {
		warn("nftables.service", "both firewalld and nftables.service report active; competing service rulesets are not managed by ai-hek")
	}

	resolver := workload.Resolver{Scope: cfg.Workload.Scope, User: cfg.Workload.User, Slice: cfg.Workload.Slice, Unit: cfg.Workload.Unit}
	info, rerr := resolver.Resolve()
	if rerr != nil {
		fail("workload", rerr.Error())
	} else {
		detail := fmt.Sprintf("anchor /sys/fs/cgroup/%s (level %d) exists; unit cgroup %s", info.AnchorPath, info.Level, map[bool]string{true: "present inside slice", false: "absent (unit not in slice or stopped)"}[info.UnitExists])
		if info.UnitExists {
			ok("workload", detail)
		} else {
			fail("workload", detail)
		}
		procs, perr := workload.AnchorProcs("", info.AnchorPath)
		if perr != nil {
			warn("workload-processes", "cannot inspect anchor cgroup: "+perr.Error())
		} else {
			uniq := uniqueSorted(procs)
			if len(uniq) == 0 {
				warn("workload-processes", "no processes currently in the anchor slice")
			} else {
				detail := "processes: " + strings.Join(uniq, ", ")
				if hasAnyPrefix(uniq, "pasta") || hasAnyPrefix(uniq, "conmon") {
					ok("workload-processes", detail)
				} else {
					warn("workload-processes", detail+" (no pasta/conmon currently visible)")
				}
			}
		}
	}

	if present, verr := nft.Verify(ctx); verr != nil {
		warn("firewall-table", "cannot read back inet ai_hek: "+verr.Error())
	} else if present {
		ok("firewall-table", "inet ai_hek is present with workload chains")
	} else {
		warn("firewall-table", "inet ai_hek is not installed (expected before the service starts, or after drift)")
	}

	cat, cerr := access.NewCatalog(cfg)
	if cerr != nil {
		fail("targets", cerr.Error())
	} else if names := cat.Hostnames(); len(names) > 0 {
		var q dns.Querier
		if c, err := dns.NewClient(cfg.DNS.Resolvers, cfg.DNS.QueryTimeout.Duration); err != nil {
			fail("dns", "client setup failed: "+err.Error())
		} else {
			q = c
			m := dns.NewManager(dns.Config{RefreshInterval: cfg.DNS.RefreshInterval.Duration, QueryTimeout: cfg.DNS.QueryTimeout.Duration, RespectTTL: cfg.DNS.RespectTTL}, q, time.Now, newLoggerLevel("error"))
			m.SetNames(names)
			dctx, dcancel := context.WithTimeout(ctx, 30*time.Second)
			m.RefreshAll(dctx)
			dcancel()
			bad := 0
			var parts []string
			for _, s := range m.Snapshot(time.Now()) {
				line := s.Name + " v4=" + s.V4.Status + " v6=" + s.V6.Status
				if s.V4.Status == dns.StatusError || s.V6.Status == dns.StatusError {
					bad++
				}
				parts = append(parts, line)
			}
			if bad > 0 {
				warn("dns", strings.Join(parts, "; ")+" (names with errors will fail closed)")
			} else {
				ok("dns", strings.Join(parts, "; "))
			}
		}
	} else {
		ok("dns", "no DNS-backed names configured")
	}

	printDoctor(rep, *jsonOut)
	if !rep.OK {
		return 1
	}
	return 0
}

func printDoctor(rep *doctorReport, asJSON bool) {
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		return
	}
	for _, c := range rep.Checks {
		label := strings.ToUpper(c.Status)
		fmt.Printf("[%-4s] %-20s %s\n", label, c.Name, c.Detail)
	}
}

func capEff() (uint64, error) {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "CapEff:") {
			return strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "CapEff:")), 16, 64)
		}
	}
	return 0, fmt.Errorf("CapEff not found")
}

func uniqueSorted(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func hasAnyPrefix(in []string, prefix string) bool {
	for _, s := range in {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}
