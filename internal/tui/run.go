package tui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/pdostal/ai-hek/internal/app"
)

// API is the subset of the ai-hek HTTP API used by the TUI.
type API interface {
	Status(ctx context.Context) (app.Status, error)
	Targets(ctx context.Context) ([]app.TargetView, error)
	Unlock(ctx context.Context, id, duration string) error
	Lock(ctx context.Context, id string) error
	Lockdown(ctx context.Context) error
	SetInternet(ctx context.Context, enabled bool) error
}

// Options configures the interactive loop.
type Options struct {
	Refresh time.Duration
	Color   bool
}

func IsTerminal(in, out *os.File) bool {
	return term.IsTerminal(int(in.Fd())) && term.IsTerminal(int(out.Fd()))
}

type resultKind int

const (
	resultRefresh resultKind = iota
	resultUnlock
	resultLock
	resultInternet
	resultLockdown
)

type actionResult struct {
	kind    resultKind
	status  app.Status
	targets []app.TargetView
	message string
	err     error
}

func fetchSnapshot(ctx context.Context, api API) (app.Status, []app.TargetView, error) {
	status, err := api.Status(ctx)
	if err != nil {
		return app.Status{}, nil, err
	}
	targets, err := api.Targets(ctx)
	if err != nil {
		return app.Status{}, nil, err
	}
	return status, targets, nil
}

func fetchResult(api API, kind resultKind) actionResult {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	status, targets, err := fetchSnapshot(ctx, api)
	return actionResult{kind: kind, status: status, targets: targets, err: err}
}

func runAction(api API, kind resultKind, targetID, duration string, internet bool, message string) actionResult {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var err error
	switch kind {
	case resultUnlock:
		err = api.Unlock(ctx, targetID, duration)
	case resultLock:
		err = api.Lock(ctx, targetID)
	case resultInternet:
		err = api.SetInternet(ctx, internet)
	case resultLockdown:
		err = api.Lockdown(ctx)
	}
	if err != nil {
		return actionResult{kind: kind, err: err}
	}
	status, targets, err := fetchSnapshot(ctx, api)
	if err != nil {
		return actionResult{kind: kind, err: err}
	}
	return actionResult{kind: kind, status: status, targets: targets, message: message}
}

// Run executes the interactive TUI until the user quits.
func Run(ctx context.Context, api API, in, out *os.File, opts Options) error {
	if !IsTerminal(in, out) {
		return errors.New("stdin and stdout must be a terminal")
	}
	refresh := opts.Refresh
	if refresh <= 0 {
		refresh = 5 * time.Second
	}

	initCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	status, targets, err := fetchSnapshot(initCtx, api)
	cancel()
	if err != nil {
		return err
	}
	model := &Model{}
	model.ApplySnapshot(status, targets)

	oldState, err := term.MakeRaw(int(in.Fd()))
	if err != nil {
		return fmt.Errorf("switch terminal to raw mode: %w", err)
	}
	defer func() { _ = term.Restore(int(in.Fd()), oldState) }()
	_, _ = io.WriteString(out, "\x1b[?1049h\x1b[?25l\x1b[0m")
	defer func() { _, _ = io.WriteString(out, "\x1b[?25h\x1b[0m\x1b[?1049l") }()

	getSize := func() (int, int) {
		w, h, err := term.GetSize(int(out.Fd()))
		if err != nil || w <= 0 || h <= 0 {
			return 80, 24
		}
		return w, h
	}
	draw := func() {
		w, h := getSize()
		lines := Render(model, w, h, opts.Color)
		var b strings.Builder
		b.WriteString("\x1b[H\x1b[2J")
		for i, line := range lines {
			if i > 0 {
				b.WriteString("\r\n")
			}
			b.WriteString(line)
		}
		b.WriteString("\x1b[0m")
		_, _ = io.WriteString(out, b.String())
	}
	draw()

	keyCh := make(chan keyEvent, 16)
	go readKeys(in, keyCh)
	results := make(chan actionResult, 2)
	ticker := time.NewTicker(refresh)
	defer ticker.Stop()
	winch := make(chan os.Signal, 1)
	signal.Notify(winch, syscall.SIGWINCH)
	defer signal.Stop(winch)

	busy := false
	startAction := func(fn func() actionResult) {
		busy = true
		model.Busy = true
		model.SetMessage("working…", false)
		draw()
		go func() { results <- fn() }()
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-winch:
			draw()
		case <-ticker.C:
			if !busy {
				busy = true
				go func() { results <- fetchResult(api, resultRefresh) }()
			}
		case result := <-results:
			busy = false
			model.Busy = false
			if result.err != nil {
				model.SetMessage(result.err.Error(), true)
			} else {
				model.ApplySnapshot(result.status, result.targets)
				if result.kind != resultRefresh {
					model.SetMessage(result.message, false)
				}
			}
			draw()
		case ev, ok := <-keyCh:
			if !ok {
				return nil
			}
			switch ev.kind {
			case keyCtrlC:
				return nil
			case keyRune:
				if ev.r == 'q' {
					return nil
				}
				model.AppendFilter(ev.r)
			case keyBackspace:
				model.BackspaceFilter()
			case keyEsc:
				model.ClearFilter()
			case keyUp:
				model.Move(-1)
			case keyDown:
				model.Move(1)
			case keyPageUp:
				model.Move(-10)
			case keyPageDown:
				model.Move(10)
			case keyLeft:
				model.CycleDuration(-1)
			case keyRight:
				model.CycleDuration(1)
			case keySpace:
				if !busy {
					if t, ok := model.SelectedTarget(); ok {
						if !t.Locked {
							startAction(func() actionResult {
								return runAction(api, resultLock, t.ID, "", false, "Locked "+t.Name)
							})
						} else if len(t.ResolvedIPs) == 0 {
							model.SetMessage("No resolved address for "+t.Name, true)
						} else {
							dur := model.DurationValue()
							msg := "Unlocked " + t.Name
							if dur != "" {
								msg += " for " + dur
							}
							startAction(func() actionResult {
								return runAction(api, resultUnlock, t.ID, dur, false, msg)
							})
						}
					}
				}
			case keyCtrlT:
				if !busy {
					want := !model.Status.Internet.Enabled
					msg := "Internet disabled"
					if want {
						msg = "Internet enabled"
					}
					startAction(func() actionResult {
						return runAction(api, resultInternet, "", "", want, msg)
					})
				}
			case keyCtrlL:
				if !busy {
					startAction(func() actionResult {
						return runAction(api, resultLockdown, "", "", false, "All targets locked")
					})
				}
			}
			draw()
		}
	}
}
