# AGENTS.md

## What this is

`ai-hek` is a single-binary Go network access controller for isolated Linux
workloads. It owns `table inet ai_hek` and enforces a default-deny policy using
nftables `socket cgroupv2` matching in the host output hook.

## Architecture

- `internal/config`: strict YAML configuration, duration parser, validation.
- `internal/workload`: resolves the anchored systemd slice cgroup path and
  verifies the configured unit lives inside it.
- `internal/dns`: TTL-aware A/AAAA resolver with explicit stale/failure state.
- `internal/access`: target model, duration precedence, active grants.
- `internal/firewall`: desired-state model and nftables renderer/apply/readback.
- `internal/app`: serialised state changes, reconcile loop, audit events.
- `internal/auth`: token comparison, memory or token-bound persisted sessions, CSRF, login rate limiting.
- `internal/api`, `internal/web`: REST API v1 and embedded accessible light/dark UI.
- `internal/tui`: minimal terminal UI (filtering, duration arrows, lock/unlock, Internet, lockdown, adaptive ANSI colours).
- `cmd/ai-hek`: `server`, bare `ai-hek` TUI launcher, CLI client, `check-config`, `doctor`, `generate-token`.

## Non-negotiable security rules

- Never touch any nftables table other than `inet ai_hek`; never flush rulesets.
- Never reload, stop or edit firewalld config or its table. ai-hek lives in its
  own table alongside firewalld.
- Never disable a grant without atomic kernel success; never report success
  before the firewall transaction and readback succeed.
- Grants are memory state plus kernel timeouts only. Never persist or restore
  temporary grants. Only web sessions may persist, optionally via
  `auth.session_file`, stored `0600` and bound to the token digest.
- Inbound service replies may bypass outbound drops only in established reply
  direction (`ct state established ct direction reply accept`) and must not set
  conntrack label 127 or allow new outbound connections to protected networks.
- All mutations go through the single reconcile loop in `internal/app`.
- No shell invocation with untrusted strings. `nft` is invoked directly with a
  generated script on stdin and a fixed argument vector.
- Never log tokens, Authorization headers, session IDs or CSRF tokens.
- No local or personal hostnames in the repo; use generic fixtures.

## Workload anchor

nftables resolves `socket cgroupv2` paths to numeric cgroup IDs at rule load and
does not follow a recreated cgroup. The workload unit therefore runs inside an
anchored slice (`ai-hek-workload.slice` in examples) kept alive by an anchor
unit. `ai-hek` refuses readiness when the anchor is missing or the unit is not
inside it.

## Testing rules

- Unit tests use mocked firewall/DNS boundaries.
- Kernel tests live under `tests/` with the `kernel` build tag and require root
  or CAP_NET_ADMIN; they run in isolated netns/containers.
- A missing privileged environment is reported as not run, never as passed.

## Conventions

- Go 1.26+, standard library by default, minimal dependencies (`yaml.v3`,
  `miekg/dns`).
- Apache-2.0. Commits are incremental and release-worthy.
- Release versions: default patch bump; `Release: minor` or `Release: major`
  trailer in the merge commit for larger bumps.
- See `docs/plan.md` for the live development plan.
