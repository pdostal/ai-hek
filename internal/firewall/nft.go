package firewall

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
)

// Backend applies and verifies the rendered nftables policy.
type Backend interface {
	Apply(ctx context.Context, script string) error
	Verify(ctx context.Context) (bool, error)
}

// Nft invokes the nft binary directly, with a fixed argument vector and the
// generated script on stdin. It never uses a shell.
type Nft struct {
	Binary string
}

func (n *Nft) binary() string {
	if n.Binary != "" {
		return n.Binary
	}
	return "nft"
}

// Apply loads a complete render in one nft transaction.
func (n *Nft) Apply(ctx context.Context, script string) error {
	cmd := exec.CommandContext(ctx, n.binary(), "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(out.String())
		if len(msg) > 2048 {
			msg = msg[:2048] + "..."
		}
		return fmt.Errorf("nft transaction failed: %w: %s", err, msg)
	}
	return nil
}

// Verify checks that our table and both workload chains are present.
func (n *Nft) Verify(ctx context.Context) (bool, error) {
	cmd := exec.CommandContext(ctx, n.binary(), "list", "table", "inet", TableName)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	if err != nil {
		msg := out.String()
		if strings.Contains(msg, "No such file or directory") || strings.Contains(msg, "No such file") {
			return false, nil
		}
		return false, fmt.Errorf("nft readback failed: %w: %s", err, strings.TrimSpace(msg))
	}
	text := out.String()
	if !strings.Contains(text, "chain workload_out") || !strings.Contains(text, "chain workload_in") ||
		!strings.Contains(text, "socket cgroupv2") {
		return false, nil
	}
	return true, nil
}

// Available reports whether the nft binary can be executed.
func (n *Nft) Available(ctx context.Context) error {
	if _, err := exec.LookPath(n.binary()); err != nil {
		return fmt.Errorf("nft binary not found: %w", err)
	}
	cmd := exec.CommandContext(ctx, n.binary(), "--version")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft --version failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
