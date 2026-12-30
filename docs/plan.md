# Development plan

Status: implementation started.

- [x] Phase 1: repository, license, docs, CI skeleton, Dependabot, gitleaks.
- [ ] Phase 2: anchored-slice and Pasta feasibility on the real host; nftables
  renderer and kernel tests.
- [ ] Phase 3: firewall policy, internet switch, grants, timeouts and hard
  revocation.
- [ ] Phase 4: config, DNS, access manager, auth, API, audit, diagnostics.
- [ ] Phase 5: embedded web UI, CLI, Home Assistant and deployment docs.
- [ ] Phase 6: release workflow, artifacts, host deployment and guarded cutover.

## Decisions

- Public repository `pdostal/ai-hek`, `master` branch, Apache-2.0.
- Dedicated table `inet ai_hek` is always the enforcement table, including when
  firewalld is active. Firewalld owns only `inet firewalld`.
- Workload cgroup matching uses a persistent anchored slice because nftables
  pins cgroupv2 rules to numeric cgroup IDs.
- Configured targets are reserved from generic internet access. Unlocking a
  target is the only way to reach it.
- Grants and DNS-derived entries have kernel timeouts. Generic internet
  permission is capped by the earliest protected/target DNS expiry so a dead
  daemon fails closed.
- Allowed flows carry a conntrack label; outbound and return traffic are both
  re-checked against current permissions.
- No local hostnames in the repository; real host configuration lives only on
  the host.
