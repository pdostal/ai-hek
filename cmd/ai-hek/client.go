package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/pdostal/ai-hek/internal/app"
	"github.com/pdostal/ai-hek/internal/auth"
	"github.com/pdostal/ai-hek/internal/config"
)

type apiClient struct {
	base  string
	token string
	http  *http.Client
}

func loadClient(configFlag string) (*apiClient, config.Config, error) {
	cfg, err := config.Load(config.Path(configFlag))
	if err != nil {
		return nil, config.Config{}, err
	}
	token, _, err := auth.ResolveToken(cfg.Auth.TokenFile, os.Getenv)
	if err != nil {
		return nil, config.Config{}, err
	}
	base := strings.TrimRight(os.Getenv("AI_HEK_URL"), "/")
	if base == "" {
		host, port, err := net.SplitHostPort(cfg.Server.Listen)
		if err != nil {
			return nil, config.Config{}, fmt.Errorf("server.listen: %w", err)
		}
		if host == "" || host == "0.0.0.0" || host == "::" {
			host = "127.0.0.1"
		}
		base = "http://" + net.JoinHostPort(host, port)
	}
	return &apiClient{base: base, token: token, http: &http.Client{Timeout: 20 * time.Second}}, cfg, nil
}

type apiErrorBody struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func (c *apiClient) do(method, path string, body any, out any) error {
	return c.doContext(context.Background(), method, path, body, out)
}

func (c *apiClient) doContext(ctx context.Context, method, path string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(data)
	} else if method == http.MethodPost || method == http.MethodPut {
		reader = strings.NewReader("{}")
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if reader != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("connect to %s: %w", c.base, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode >= 400 {
		var eb apiErrorBody
		if json.Unmarshal(data, &eb) == nil && eb.Error.Code != "" {
			return fmt.Errorf("%s: %s", eb.Error.Code, eb.Error.Message)
		}
		return fmt.Errorf("request failed with HTTP %d", resp.StatusCode)
	}
	if out != nil && len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func boolWord(b bool, yes, no string) string {
	if b {
		return yes
	}
	return no
}

func printStatus(st app.Status) {
	fmt.Printf("ready: %s", boolWord(st.Ready, "yes", "no"))
	if !st.Ready && st.ReadyReason != "" {
		fmt.Printf(" (%s)", st.ReadyReason)
	}
	fmt.Println()
	iv := st.Internet
	state := "disabled"
	if iv.Enabled {
		state = "enabled"
		if iv.Effective {
			state += ", effective"
		} else {
			state += ", BLOCKED"
			if iv.BlockedReason != "" {
				state += ": " + iv.BlockedReason
			}
		}
	}
	fmt.Printf("internet: %s (default: %s)\n", state, boolWord(iv.Default, "enabled", "disabled"))
	fmt.Printf("workload: %s in %s (inside slice: %s)\n", st.Workload.Unit, st.Workload.Slice, boolWord(st.Workload.InSlice, "yes", "no"))
	if st.Workload.AnchorPath != "" {
		fmt.Printf("anchor cgroup: /sys/fs/cgroup/%s (level %d)\n", st.Workload.AnchorPath, st.Workload.CgroupLevel)
	}
	fw := st.Firewall
	fmt.Printf("firewall: %s present: %s", fw.Table, boolWord(fw.TableOK, "yes", "no"))
	if fw.Error != "" {
		fmt.Printf(" (%s)", fw.Error)
	}
	fmt.Println()
	fmt.Printf("default duration: %s\n", st.DefaultAccess)
	for _, d := range st.DNS {
		fmt.Printf("dns %s: IPv4=%s", d.Name, d.V4.Status)
		if len(d.V4.Addresses) > 0 {
			fmt.Printf(" [%s]", strings.Join(d.V4.Addresses, ", "))
		}
		fmt.Printf(" IPv6=%s", d.V6.Status)
		if len(d.V6.Addresses) > 0 {
			fmt.Printf(" [%s]", strings.Join(d.V6.Addresses, ", "))
		}
		if d.V4.Error != "" {
			fmt.Printf(" (%s)", d.V4.Error)
		}
		if d.V6.Error != "" {
			fmt.Printf(" (%s)", d.V6.Error)
		}
		fmt.Println()
	}
}

func printTargetList(targets []app.TargetView) {
	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "TARGET\tSTATUS\tREMAINING\tPORTS\tRESOLVED")
	for _, t := range targets {
		status, remaining := "locked", "-"
		if !t.Locked {
			status, remaining = "unlocked", t.Remaining
		}
		ports := "any"
		if len(t.Ports) > 0 {
			ports = strings.Join(t.Ports, ",")
		}
		resolved := strings.Join(t.ResolvedIPs, ",")
		if resolved == "" {
			resolved = "-"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", t.ID, status, remaining, ports, resolved)
	}
	_ = w.Flush()
}

func printTarget(t app.TargetView) {
	printTargetList([]app.TargetView{t})
}

func cmdStatus(args []string) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "configuration file")
	jsonOut := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	c, _, err := loadClient(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ai-hek:", err)
		return 1
	}
	var st app.Status
	if err := c.do(http.MethodGet, "/api/v1/status", nil, &st); err != nil {
		fmt.Fprintln(os.Stderr, "ai-hek:", err)
		return 1
	}
	if *jsonOut {
		if err := printJSON(st); err != nil {
			return 1
		}
		return 0
	}
	printStatus(st)
	return 0
}

func cmdList(args []string) int {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "configuration file")
	jsonOut := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	c, _, err := loadClient(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ai-hek:", err)
		return 1
	}
	var resp struct {
		Targets []app.TargetView `json:"targets"`
	}
	if err := c.do(http.MethodGet, "/api/v1/targets", nil, &resp); err != nil {
		fmt.Fprintln(os.Stderr, "ai-hek:", err)
		return 1
	}
	if *jsonOut {
		if err := printJSON(resp); err != nil {
			return 1
		}
		return 0
	}
	if len(resp.Targets) == 0 {
		fmt.Println("no targets configured")
		return 0
	}
	printTargetList(resp.Targets)
	return 0
}

func cmdUnlock(args []string) int {
	fs := flag.NewFlagSet("unlock", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "configuration file")
	duration := fs.String("duration", "", "access duration (e.g. 15m, 2h, 7d)")
	jsonOut := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: ai-hek unlock TARGET [--duration DURATION]")
		return 2
	}
	c, _, err := loadClient(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ai-hek:", err)
		return 1
	}
	body := map[string]string{}
	if *duration != "" {
		body["duration"] = *duration
	}
	var tv app.TargetView
	if err := c.do(http.MethodPost, "/api/v1/targets/"+fs.Arg(0)+"/unlock", body, &tv); err != nil {
		fmt.Fprintln(os.Stderr, "ai-hek:", err)
		return 1
	}
	if *jsonOut {
		if err := printJSON(tv); err != nil {
			return 1
		}
		return 0
	}
	fmt.Printf("unlocked %s until %s (remaining %s)\n", tv.ID, tv.GrantExpiresAt.Local().Format(time.RFC3339), tv.Remaining)
	return 0
}

func cmdLock(args []string) int {
	fs := flag.NewFlagSet("lock", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "configuration file")
	jsonOut := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: ai-hek lock TARGET")
		return 2
	}
	c, _, err := loadClient(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ai-hek:", err)
		return 1
	}
	var tv app.TargetView
	if err := c.do(http.MethodPost, "/api/v1/targets/"+fs.Arg(0)+"/lock", map[string]any{}, &tv); err != nil {
		fmt.Fprintln(os.Stderr, "ai-hek:", err)
		return 1
	}
	if *jsonOut {
		if err := printJSON(tv); err != nil {
			return 1
		}
		return 0
	}
	fmt.Printf("locked %s\n", tv.ID)
	return 0
}

func cmdLockdown(args []string) int {
	fs := flag.NewFlagSet("lockdown", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "configuration file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	c, _, err := loadClient(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ai-hek:", err)
		return 1
	}
	if err := c.do(http.MethodPost, "/api/v1/lockdown", map[string]any{}, nil); err != nil {
		fmt.Fprintln(os.Stderr, "ai-hek:", err)
		return 1
	}
	fmt.Println("all target grants revoked")
	return 0
}

func cmdReload(args []string) int {
	fs := flag.NewFlagSet("reload", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "configuration file")
	jsonOut := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	c, _, err := loadClient(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ai-hek:", err)
		return 1
	}
	var resp struct {
		Status          string `json:"status"`
		Targets         int    `json:"targets"`
		Hostnames       int    `json:"hostnames"`
		DefaultDuration string `json:"default_duration"`
	}
	if err := c.do(http.MethodPost, "/api/v1/reload", map[string]any{}, &resp); err != nil {
		fmt.Fprintln(os.Stderr, "ai-hek:", err)
		return 1
	}
	if *jsonOut {
		if err := printJSON(resp); err != nil {
			return 1
		}
		return 0
	}
	fmt.Printf("configuration reloaded: %d targets, %d hostnames, default duration %s\n", resp.Targets, resp.Hostnames, resp.DefaultDuration)
	return 0
}

func cmdInternet(args []string) int {
	if len(args) == 0 || (args[0] != "enable" && args[0] != "disable") {
		fmt.Fprintln(os.Stderr, "usage: ai-hek internet enable|disable [--config PATH] [--json]")
		return 2
	}
	want := args[0] == "enable"
	fs := flag.NewFlagSet("internet", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "configuration file")
	jsonOut := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	c, _, err := loadClient(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ai-hek:", err)
		return 1
	}
	var iv app.InternetView
	if err := c.do(http.MethodPut, "/api/v1/internet", map[string]bool{"enabled": want}, &iv); err != nil {
		fmt.Fprintln(os.Stderr, "ai-hek:", err)
		return 1
	}
	if *jsonOut {
		if err := printJSON(iv); err != nil {
			return 1
		}
		return 0
	}
	state := "disabled"
	if iv.Enabled {
		state = "enabled"
		if !iv.Effective {
			state = "enabled but blocked (" + iv.BlockedReason + ")"
		}
	}
	fmt.Printf("Internet access %s\n", state)
	return 0
}

func cmdCheckConfig(args []string) int {
	fs := flag.NewFlagSet("check-config", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "configuration file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	path := config.Path(*cfgPath)
	cfg, err := config.Load(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ai-hek:", err)
		return 1
	}
	fmt.Printf("configuration valid: %s\n", path)
	fmt.Printf("workload: %s (%s scope, slice %s)\n", cfg.Workload.Unit, cfg.Workload.Scope, cfg.Workload.Slice)
	fmt.Printf("firewall backend: %s\n", cfg.Firewall.Backend)
	fmt.Printf("targets: %d, default duration: %s, internet default: %t\n", len(cfg.Targets), config.FormatDuration(cfg.Access.DefaultDuration.Duration), cfg.Network.InternetEnabled)
	if os.Getenv("AI_HEK_TOKEN") == "" && cfg.Auth.TokenFile == "" {
		fmt.Fprintln(os.Stderr, "warning: no token configured (set AI_HEK_TOKEN or auth.token_file) — server will refuse to start")
	}
	return 0
}
