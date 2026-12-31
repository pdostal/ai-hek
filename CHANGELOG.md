# Changelog

All notable changes are documented here. The project uses semantic versioning;
releases and binaries are published from GitHub Actions on successful pushes to
`master`.

## v0.1.12

- Accept established reply-direction packets in `workload_out` so clients in
  protected networks can use published workload services (such as OpenCode)
  while workload-initiated connections to protected networks stay blocked.
- Add live configuration reload: `SIGHUP`/`systemctl reload ai-hek`,
  authenticated `POST /api/v1/reload`, and `ai-hek reload`. Reload validates
  atomically, rejects restart-only `server.listen`/`auth.*` changes, preserves
  unchanged grants, revokes changed/removed target grants, preserves the
  Internet switch unless `internet_enabled` changes, reconfigures DNS/log level
  and rolls back on firewall apply failure.
- Add `ExecReload=/bin/kill -HUP $MAINPID` to the systemd unit and audit
  `config_reload` / `config_reload_failed` events.

## v0.1.11

- Mobile web UI: hide firewall backend and workload details under 600px so the
  readiness status and Internet/Lock all buttons stay on one row; collapse each
  target to one line with name, timeout and lock/unlock rocker.
- Add a 180×180 opaque `apple-touch-icon.png` plus 32×32 PNG favicon and iOS
  home-screen meta tags so the icon appears when adding the UI to an iPhone
  home screen.

## v0.1.10

- Add a minimal no-sudo TUI launched by bare `ai-hek`: type-to-filter targets,
  arrow selection, Left/Right duration cycling (default sends no duration),
  Space lock/unlock, Ctrl+T Internet toggle, Ctrl+L lockdown, adaptive
  light/dark ANSI colours and a wrapping key legend.
- TUI connects via plain HTTP or HTTPS and reads `AI_HEK_TOKEN`, `--token-file`
  or `$XDG_CONFIG_HOME/ai-hek/token`; `AI_HEK_URL`/`--url` select the server.
- Rename the daemon command from `ai-hek serve` to `ai-hek server` and update
  the shipped unit and docs.

## v0.1.9

- Update README and docs to match the deployed behaviour: web UI features,
  persistent sessions, target precedence and DNS failure handling, and the
  `master` branch. Complete the development plan and release history entries.

## v0.1.8

- Animate the lock/unlock rocker when a grant changes.
- Remove the disable-Internet confirmation popup, capitalise Internet in
  audit/CLI text, and show explicit `Internet enabled` / `Internet disabled`
  entries in the web activity log.
- Use the header shield emoji as the favicon.

## v0.1.7

- Do not block generic internet when a target hostname fails DNS; only
  unresolved protected-network hostnames still fail closed. Resolved target
  TTLs still cap the generic internet permit.
- Web UI: merge firewall backend and workload status into the status line,
  replace Lock/Unlock buttons with a fixed-width rocker toggle showing a
  padlock, and stop printing Locked/Unlocked messages.

## v0.1.6

- Rename the default branch from `main` to `master` in workflows and docs.
- Web UI: follow the browser's light/dark colour preference, refresh the
  header with a brand mark, label the default duration `24h`, remove the
  `Default: <duration>` line, and show firewall backend plus workload status.

## v0.1.5

- Persist web login sessions across service restarts via `auth.session_file`;
  records are stored `0600`, bound to the token digest, and cleared on token
  rotation or logout. The shipped unit creates `/var/lib/ai-hek` via
  `StateDirectory=ai-hek`.

## v0.1.4

- Remove the collapsible DNS and Activity panels from the web UI; activity is
  always visible and DNS status stays on each target.

## v0.1.2

- Allow targets inside `protected_networks` and `allowed_networks`; document
  and test precedence: active grants override both, while a locked target stays
  reserved.
- Resolve single-label hostnames using resolv.conf search domains and `ndots`
  when using system resolvers.
- Simplify the web interface to a minimal target list with compact controls,
  collapsed DNS/activity details and inline error messages. Unlock now uses
  the target/global default duration unless a preset or custom duration is
  chosen, and unresolved targets show why before a 422 can happen.

## v0.1.3

- Use a generic single-label hostname fixture in DNS resolver tests.

## v0.1.1

- Fix the release workflow so the tag can be pushed from the build job.

## v0.1.0

- Initial ai-hek controller: native nftables table `inet ai_hek`, anchored
  systemd slice matching via `socket cgroupv2`, default-deny policy, permanent
  network exceptions, per-target grants with TCP/UDP port restrictions and
  kernel-enforced timeouts.
- DNS-aware protected, allowed and target addresses with TTL handling, stale
  retention and fail-closed generic internet gating.
- Conntrack-label return-path enforcement for revoking established flows.
- Internet switch, lockdown, rollback on failed firewall apply, in-memory audit
  events, strict YAML configuration and `check-config` / `doctor` commands.
- Embedded web interface with token login, accessible controls and live
  firewall status; versioned REST API and OpenAPI description.
- CLI as authenticated API client; systemd service, workload anchor and
  firewalld/nftables coexistence examples; Home Assistant YAML examples.
- CI with race tests, govulncheck, gitleaks, Dependabot, cross-builds, kernel
  nftables test and same-workflow automatic semantic versioning and releases.
