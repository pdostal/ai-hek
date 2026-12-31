# Development plan

Status: implemented and deployed.

- [x] Phase 1: repository, license, docs, CI skeleton, Dependabot, gitleaks.
- [x] Phase 2: anchored-slice and Pasta feasibility on the real host; nftables
  renderer and kernel tests.
- [x] Phase 3: firewall policy, internet switch, grants, timeouts and hard
  revocation.
- [x] Phase 4: config, DNS, access manager, auth, API, audit, diagnostics.
- [x] Phase 5: embedded web UI, CLI, Home Assistant and deployment docs.
- [x] Phase 6: release workflow, artifacts, host deployment and guarded cutover.

## Decisions

- Public repository `pdostal/ai-hek`, `master` branch, Apache-2.0.
- Dedicated table `inet ai_hek` is always the enforcement table, including when
  firewalld is active. Firewalld owns only `inet firewalld`.
- Workload cgroup matching uses a persistent anchored slice because nftables
  pins cgroupv2 rules to numeric cgroup IDs.
- Configured targets are reserved from generic internet access. Unlocking a
  target is the only way to reach it.
- Grants and DNS-derived entries have kernel timeouts. Generic internet
  permission is capped by the earliest resolved protected/target DNS expiry so
  a dead daemon fails closed. Unresolved protected-network names withhold
  generic internet; unresolved target names disable only that target.
- Allowed flows carry a conntrack label; outbound and return traffic are both
  re-checked against current permissions.
- Web login sessions optionally persist across restarts via `auth.session_file`
  (`0600`, bound to the token digest); grants never persist.
- Embedded web UI follows the browser light/dark preference, uses a fixed-width
  animated padlock rocker and an always-visible activity log.
- Bare `ai-hek` launches a minimal no-sudo TUI; the daemon runs as
  `ai-hek server`. The TUI authenticates with `AI_HEK_TOKEN` or a user token
  file, supports plain HTTP and HTTPS, filters targets by typing, cycles unlock
  duration with Left/Right, and uses adaptive ANSI colours.
- Replies to connections initiated inbound to workload-published services are
  accepted in `workload_out` (`ct state established ct direction reply`) without
  setting the conntrack label or allowing new outbound connections to protected
  networks.
- Live configuration reload is available via SIGHUP/systemd, authenticated
  `POST /api/v1/reload`, and `ai-hek reload`; `server.listen` and `auth.*` are
  restart-only. Reload validates first, preserves unchanged grants, revokes
  changed/removed target grants, preserves the Internet switch unless its
  default changed, and rolls back on apply failure.
- No local hostnames in the repository; real host configuration lives only on
  the host.
