package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/pdostal/ai-hek/internal/auth"
	"github.com/pdostal/ai-hek/internal/buildinfo"
	"github.com/pdostal/ai-hek/internal/tui"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		if tui.IsTerminal(os.Stdin, os.Stdout) {
			return cmdTUI(nil)
		}
		usage()
		return 2
	}
	if strings.HasPrefix(args[0], "-") && args[0] != "-h" && args[0] != "--help" {
		return cmdTUI(args)
	}
	switch args[0] {
	case "server":
		return cmdServe(args[1:])
	case "status":
		return cmdStatus(args[1:])
	case "list":
		return cmdList(args[1:])
	case "unlock":
		return cmdUnlock(args[1:])
	case "lock":
		return cmdLock(args[1:])
	case "lockdown":
		return cmdLockdown(args[1:])
	case "reload":
		return cmdReload(args[1:])
	case "internet":
		return cmdInternet(args[1:])
	case "check-config":
		return cmdCheckConfig(args[1:])
	case "doctor":
		return cmdDoctor(args[1:])
	case "wait-ready":
		return cmdWaitReady(args[1:])
	case "generate-token":
		tok, err := auth.GenerateToken()
		if err != nil {
			fmt.Fprintln(os.Stderr, "ai-hek:", err)
			return 1
		}
		fmt.Println(tok)
		return 0
	case "version":
		fmt.Println(buildinfo.String())
		return 0
	case "help", "-h", "--help":
		usage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "ai-hek: unknown command %q\n", args[0])
		usage()
		return 2
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `ai-hek — default deny, unlock on demand

Usage:
  ai-hek [--url URL] [--token-file PATH]
  ai-hek server [--config PATH]
  ai-hek status [--config PATH] [--json]
  ai-hek list [--config PATH] [--json]
  ai-hek unlock TARGET [--duration DURATION] [--config PATH] [--json]
  ai-hek lock TARGET [--config PATH] [--json]
  ai-hek lockdown [--config PATH]
  ai-hek reload [--config PATH] [--json]
  ai-hek internet enable|disable [--config PATH] [--json]
  ai-hek check-config [--config PATH]
  ai-hek doctor [--config PATH] [--json]
  ai-hek wait-ready [--timeout DURATION]
  ai-hek generate-token
  ai-hek version

Running ai-hek with no arguments opens the interactive TUI when stdin/stdout is
a terminal. The TUI reads AI_HEK_TOKEN or --token-file (default
$XDG_CONFIG_HOME/ai-hek/token) and connects to AI_HEK_URL or --url (default
http://127.0.0.1:8080; plain http:// and https:// are supported).

Client commands talk to the running service using AI_HEK_URL and AI_HEK_TOKEN,
falling back to server.listen and auth.token_file from the configuration.
Environment: AI_HEK_CONFIG, AI_HEK_LISTEN, AI_HEK_LOG_LEVEL, AI_HEK_TOKEN, AI_HEK_URL.
`)
}
