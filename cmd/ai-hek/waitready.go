package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/pdostal/ai-hek/internal/app"
)

// cmdWaitReady blocks until ai-hek has installed the baseline table for the
// anchor slice. It is meant as an ExecStartPre gate for the workload unit.
func cmdWaitReady(args []string) int {
	fs := flag.NewFlagSet("wait-ready", flag.ContinueOnError)
	timeout := fs.Duration("timeout", 60*time.Second, "maximum time to wait")
	marker := fs.String("marker", app.DefaultMarkerPath, "readiness marker path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	deadline := time.Now().Add(*timeout)
	for {
		if _, err := os.Stat(*marker); err == nil {
			return 0
		}
		if time.Now().After(deadline) {
			fmt.Fprintf(os.Stderr, "ai-hek: enforcement not ready after %s (missing %s)\n", *timeout, *marker)
			return 1
		}
		time.Sleep(250 * time.Millisecond)
	}
}
