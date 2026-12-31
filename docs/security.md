# Security model

## What ai-hek enforces

- The controlled workload is identified by host-side sockets whose cgroup
  matches the anchored workload slice (`socket cgroupv2` in the output hook).
  Container IP addresses, dynamic PIDs and netfilter FORWARD rules are not
  used. Pasta creates normal host-side Layer-4 sockets in the container's
  cgroup, including for rootless Podman containers.
- Default deny for matched workload traffic: only DNS (when enabled), ICMP and
  ICMPv6 (when enabled), permanent `allowed_networks`, active target grants,
  and generic internet when the switch is effective and the destination is not
  reserved are accepted.
- Protected networks, protected hostnames and every configured target are
  reserved. Targets stay unreachable even when generic internet is enabled.
  Active grants are checked before the target reservation drop, so independent
  overlapping targets can be unlocked and revoked independently.
- Precedence, highest first: management hard drop; established
  reply-direction packets for connections initiated inbound to workload
  sockets; DNS/ICMP exceptions; active target grants; locked-target
  reservation drop; `allowed_networks`; generic internet (excluding protected
  networks/hostnames); default drop. A target may therefore live inside a
  protected or allowed network: it stays blocked while locked, and an explicit
  unlock takes precedence over both.
- Inbound service replies (`ct state established ct direction reply accept`)
  are accepted in `workload_out` without setting conntrack label `127`. This
  lets clients inside protected networks connect inbound to published workload
  services (for example a web UI or API) while preventing the workload from
  initiating new outbound connections to those protected networks. Host
  firewalld and application authentication still apply to published services.
- Port-restricted grants apply to TCP and UDP; ICMP/ICMPv6 remains globally
  allowed by policy and cannot be restricted per target.
- Every temporary grant and DNS-derived set element carries a kernel nftables
  timeout. Expiry happens in the kernel even if ai-hek crashes.
- Allowed flows are tagged with conntrack label bit 127 (firewalld does not use
  ct labels). Return packets are only accepted for tagged flows and are
  re-evaluated against current permissions. Revocation removes both directions
  for existing connections as well as new ones. Data already sitting in kernel
  or Pasta socket buffers may still be delivered after revocation; no new
  network packets are accepted.
- Every policy change is one atomic nftables transaction replacing only
  `table inet ai_hek`, followed by a kernel read-back. API success is returned
  only after both succeed. A failed apply leaves the previous table and rolls
  back in-memory state.
- Internet enabled/disabled state and grants live only in memory. Startup
  applies the configured default internet state and no grants. A clean stop
  applies baseline-only, internet-off state.
- The management API is hard-dropped for workload traffic to local host
  addresses on the API listen port and any configured `management_ports`,
  before grants, DNS or internet rules.

## Authentication and transport

- Token precedence: `AI_HEK_TOKEN`, then `auth.token_file`, otherwise the
  service refuses to start. Tokens shorter than 16 characters are rejected.
- API authentication is `Authorization: Bearer <token>` with constant-time
  comparison via fixed-length SHA-256 digests. The web UI exchanges the token
  once for a random session ID; only its SHA-256 digest is stored server-side.
- Session cookies are HttpOnly, SameSite=Strict, and Secure on TLS or when
  `X-Forwarded-Proto: https` is present. CSRF tokens are bound to the session
  and required for cookie-authenticated state-changing requests.
- With `auth.session_file` set, session records are stored in a `0600` file
  owned by the service user, together with a token digest that invalidates all
  persisted sessions when the login token changes. The raw session ID is never
  stored.
- The optional TUI uses the same bearer token auth and reads `AI_HEK_TOKEN` or
  a user-owned token file; it needs no root privileges.
- Live reload (authenticated `POST /api/v1/reload`, CLI, or SIGHUP) validates
  the entire new configuration before applying anything. Restart-only fields
  (`server.listen`, `auth.*`) are rejected with `restart_required`; invalid
  config is rejected without changing live policy. Reload is serialized with
  other mutations, preserves unchanged target grants, revokes grants for
  changed/removed targets, and rolls back atomically if the firewall apply or
  readback fails. Successful and failed reloads are audited.
- Login attempts are rate-limited per source IP (5 failures per 5 minutes).
  No `X-Forwarded-For` header is trusted for this limit.
- Tokens, cookies, CSRF values and Authorization headers are never logged.
- Security headers include a same-origin Content-Security-Policy, nosniff,
  frame denial, no-referrer, HSTS on HTTPS, and request body limits.

## Fail-closed behaviour

- Missing anchor cgroup, a unit not inside the anchor, missing kernel table,
  failed apply, or failed read-back makes the service not ready and returns
  503 for mutating API calls.
- DNS-backed names are resolved with explicit TTL and failure states. Failed
  resolutions keep last-known addresses only until their validity expires.
  Obsolete addresses are removed on refresh. A target with no resolved
  addresses cannot be unlocked. An unresolved target hostname only disables
  that target and never blocks generic internet. A protected-network hostname
  with no valid addresses withholds generic internet because its address
  cannot be excluded from the generic permit yet.
- The generic internet permission is itself a timed set. Its timeout is the
  earliest DNS validity of resolved protected and target names minus a safety
  margin. If ai-hek dies, generic internet closes before those reserved
  entries can expire. A restart rebuilds everything from current DNS.
- DNS resolution failures for allowed-network hostnames simply grant no
  exception. No wildcard DNS rules are generated.
- Single-label or below-`ndots` hostnames are expanded with the search domains
  from `/etc/resolv.conf` when no explicit `dns.resolvers` list is configured;
  fully qualified names are queried as-is. Explicit resolver lists do not
  inherit search domains, so use FQDNs there.

## Known limitations

- **Exfiltration:** unrestricted internet access allows data exfiltration over
  any permitted channel.
- **Covert channels:** DNS and ICMP are always permitted and can carry data.
- **Compromised unlocked host:** an agent with root on an unlocked server can
  establish persistence or pivot into other systems. Unlocking is a trust
  decision.
- **IP-based DNS filtering:** shared IPs, CDNs, anycast, DNS rebinding and
  answer changes mean filtering cannot guarantee application-level hostname
  isolation. A newly resolved address can be reachable until the next refresh;
  TTLs bound how long stale addresses remain.
- **Cgroup boundary:** processes outside the anchored slice, containers using
  host networking, or sockets created before the process moved into the slice
  are not covered. Unsolicited inbound traffic to published ports is host
  traffic, not workload-originated traffic; secure published services with the
  host firewall and application authentication.
- **Existing sockets and first install:** sockets are associated with the
  cgroup they were created in. Install the baseline and use the shipped
  `wait-ready` gate before starting the workload. Moving a running unit into
  the slice is only safe once the baseline already matches the anchor slice.
- **No unfiltered window on an anchored boot:** the table rule is bound to the
  anchor slice cgroup ID. If the anchor slice itself is destroyed and
  recreated, the old rule no longer matches the new ID. ai-hek detects this,
  marks itself not ready and refuses mutations, but cannot retroactively block
  unknown packets until it reloads the rule. Keep the anchor unit enabled and
  let ai-hek reload; do not stop the anchor while the workload runs.
- **Root on the host:** ai-hek cannot stop root from editing or deleting its
  nftables table, stopping firewalld, or changing cgroup membership. It detects
  missing tables and restores policy.
- **API behind a shared reverse proxy:** L3/L4 filtering cannot distinguish URL
  paths. Give the management API a dedicated local port and list the proxy's
  port in `server.management_ports`; otherwise a workload permitted to reach a
  shared proxy port could reach the authenticated API through it.
- **Firewalld policy still applies:** ai-hek cannot override a firewalld drop.
  This is intentional; both must allow traffic. `firewall-cmd --complete-reload`
  can drop conntrack state and break active connections.
- **Kernel support:** `socket cgroupv2`, conntrack labels, nftables set
  timeouts and interval sets must be available. Missing features cause apply
  failures, which fail closed.
- **Docker/rootful containers:** not covered unless they run inside the
  anchored slice; ai-hek targets rootless Podman with Pasta and systemd
  workloads.
