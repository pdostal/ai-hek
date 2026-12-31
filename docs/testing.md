# Testing

## Automated tests

| Layer | Command | What it uses |
| --- | --- | --- |
| Unit | `go test ./...` | Pure Go, fake firewall/DNS boundaries |
| Unit + race | `go test -race ./...` | Same, race detector enabled |
| Kernel policy load | `go test -tags kernel -c ./tests && sudo ./tests.test -test.v` | Real `nft` in a private network namespace; root required |
| Static | `go vet ./...`, `gofmt -l .` | Go analysis |
| Secrets | gitleaks | Git history |
| Vulnerability | govulncheck | Go module graph |

`tests/kernel_test.go` is guarded by the `kernel` build tag and fails (not
skips) when run without root, `nft`, `unshare`, cgroup v2, or a writable cgroup
root. It creates a temporary cgroup, renders the complete policy and loads it
with `unshare -n nft -f -`, proving the kernel accepts the cgroup match, timed
interval and hash sets, conntrack labels, internet permit and management drop
rules without touching the host ruleset. CI runs it on `ubuntu-latest` with
`nftables` installed.

Unit coverage includes strict configuration validation, duration precedence,
IPv4/IPv6/CIDR parsing, target locking and rollback, lockdown, target/precedence
rules inside protected and allowed networks, DNS TTL expiry and stale
retention, search-domain expansion, CNAME following with a local DNS server,
unresolved-target vs unresolved-protected-network internet behaviour,
persistent sessions across restart and token rotation, auth/session/CSRF and
rate-limit behaviour, API authentication and error paths, live reload
validation/rollback/grant and Internet-switch semantics, DNS manager
reconfiguration, TUI filtering, selection, duration cycling, key decoding,
rendering/wrapping and HTTP/HTTPS API client behaviour, concurrent state
mutations (race job), inbound reply-direction firewall rules, and nftables
script rendering.

## Host E2E verification (privileged, isolated probe slice)

The following was executed on a real openSUSE Tumbleweed host (kernel 7.3.8,
nftables 1.1.7, Podman 6.2.1, Pasta, firewalld 2.5.2 active) against an isolated
probe slice and a rootless BusyBox-labelled probe container in that slice.
No production workload cgroup, firewalld table or host network config was
modified. The probe used target `1.1.1.1/32` restricted to TCP 443 and 80, plus
a DNS-resolved HTTPS target.

Observed results:

- Baseline: locked target timed out; generic HTTPS returned 200; DNS resolved;
  `ready=true`, table and chains read back from the kernel.
- Unlock 1h: target returned HTTP 301; generic HTTPS still 200; port 22 still
  timed out; lock returned the target to blocked immediately.
- Expiry: a 3-second grant allowed traffic immediately and timed out after
  3 seconds; expiry event was recorded.
- Internet switched off: generic HTTPS timed out, DNS still resolved, an
  unlocked target remained reachable, and enabling internet restored generic
  access. Lockdown revoked grants without changing the internet state.
- DNS-resolved target: `speed.cloudflare.com` resolved to two IPv4 and two IPv6
  addresses; locked access timed out; after unlock a throttled download was
  started. Locking mid-stream stopped file growth after the already-buffered
  ~1.2 MB drained (from 6.5 MB to 7.68 MB, then unchanged), while curl stayed
  blocked until its timeout. This is the conntrack-label return-path check in
  action, not just an allowlist removal.
- An unresolved target with no valid answer disabled only that target; an
  unresolved protected-network hostname withheld generic internet. The
  controller and DNS unit tests cover both paths plus stale retention and
  recovery.
- Clean stop left the baseline table with internet off and grants cleared.
- A host-side dead-man timer deleted only `table inet ai_hek` if a probe ran too
  long.

Subsequent live verification on the deployed host covered the newer behaviour:
unlocking a target inside a protected-network `/32` took precedence over the
protected drop; single-label target resolution used the resolver search domain;
web login sessions survived a service restart; persisted logout stayed logged
out; served UI assets include light/dark `prefers-color-scheme` rules and the
favicon; protected-network clients can reach published workload services via
accepted reply-direction flows; and live reload via SIGHUP/CLI leaves the
service ready with policy applied.

Not executed on the production host during development:

- `firewall-cmd --reload` / firewalld restart: avoided because a production
  reload can drop runtime-only firewalld rules. Firewalld coexistence relies on
  its documented nftables-backend behaviour (it only manages its own table)
  and must be verified in CI or a disposable VM with firewalld 2.5.x before
  claiming it passed.
- Live cutover of a production workload: requires restarting that workload.

## Required environment for the full privileged matrix

The GitHub-hosted kernel job covers real nftables policy loading only. Full
tests of Pasta cgroup membership, systemd user slices, driver restarts,
firewalld reloads and the live cutover need a disposable VM or self-hosted
runner with:

- openSUSE Tumbleweed or comparable recent kernel (6.6+ recommended),
- systemd PID 1 with a lingering user manager,
- rootless Podman 6.x with Pasta and a test image,
- firewalld 2.5.x with the nftables backend,
- root/CAP_NET_ADMIN and a disposable machine.

On the development host those scenarios were covered manually as above, not by
an automated CI job. A skipped or unavailable privileged test is reported as
not run, never as passed.
