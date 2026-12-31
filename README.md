# ai-hek

**Default deny. Unlock on demand.**

In Dutch, *hek* means gate: the thing that keeps everything out until you
deliberately open it. `ai-hek` is a small, self-hosted Linux network access
controller for AI coding agents and other isolated workloads. It grants and
revokes access to individual hosts, networks and services for a limited time,
without changing credentials or configuration on the destination.

It is a network-level firewall controller. It is not an SSH bastion, reverse
proxy, VPN or authentication gateway.

## How it works

- A system-level `ai-hek` service owns one nftables table, `inet ai_hek`.
- A controlled systemd service runs in a dedicated anchored slice. Host-side
  sockets belonging to that slice (including Pasta sockets of rootless Podman
  containers) are matched with `socket cgroupv2` in the host output hook.
- Protected networks, protected hostnames and every configured target stay
  locked. Unlocking a target adds a time-limited grant; locking it or letting
  the grant expire removes it.
- Grants and DNS-derived entries use nftables element timeouts, so they expire
  in the kernel even if `ai-hek` is not running. Allowed flows are marked with a
  conntrack label; return traffic is re-checked against the same policy, so
  revocation cuts established connections too.
- DNS is always allowed when enabled, as is ICMP/ICMPv6. A global internet
  switch controls generic internet access and resets to its configured default
  when `ai-hek` restarts. Grants are never restored after a restart.
- DNS names use TTL-aware A/AAAA resolution with search-domain expansion. An
  unresolved target only disables that target; an unresolved protected-network
  hostname withholds generic internet until it resolves.
- Replies on connections initiated inbound to a workload-published service are
  accepted even when the remote client is inside a protected network; this does
  not grant the workload new outbound access to protected networks.
- Firewalld is left alone. When it is active, `ai-hek` uses its own nftables
  table alongside firewalld's and never reloads, flushes or edits firewalld.

## Install

Requirements: Linux with cgroup v2, nftables 1.0.9+ with `socket cgroupv2` and
conntrack labels, systemd, and either native nftables or firewalld with the
nftables backend. Rootless Podman with Pasta is supported for the controlled
containers.

1. Download a release binary for your architecture (`linux-amd64` or
   `linux-arm64`) and `SHA256SUMS` from the GitHub Releases page.
2. Verify it:

   ```sh
   sha256sum --check SHA256SUMS --ignore-missing
   install -m 0755 ai-hek-linux-amd64 /usr/local/bin/ai-hek
   ```

3. Create a dedicated system user and configuration directory:

   ```sh
   useradd --system --no-create-home --shell /usr/sbin/nologin ai-hek
   install -d -o root -g ai-hek -m 0750 /etc/ai-hek
   cp config.example.yaml /etc/ai-hek/config.yaml
   chmod 0644 /etc/ai-hek/config.yaml
   ```

   The shipped systemd unit creates `/run/ai-hek` and `/var/lib/ai-hek`
   automatically through `RuntimeDirectory=` and `StateDirectory=`. The
   example configuration stores persistent web sessions in
   `/var/lib/ai-hek/sessions.json`; set `auth.session_file` to an empty value
   or another path if you want memory-only or custom session storage.

4. Generate a token and store it where only `root` and the `ai-hek` service can
   read it:

   ```sh
   ai-hek generate-token > /etc/ai-hek/token
   chown root:ai-hek /etc/ai-hek/token
   chmod 0640 /etc/ai-hek/token
   ```

5. Install the unit from `systemd/ai-hek.service` and the workload anchor from
   `examples/systemd/`, edit the unit and configuration for your host, then:

   ```sh
   systemd-analyze verify systemd/ai-hek.service
   install -m 0644 systemd/ai-hek.service /etc/systemd/system/ai-hek.service
   systemctl daemon-reload
   systemctl enable --now ai-hek.service
   ```

See `docs/deployment.md` for native nftables and firewalld setups, the
anchored-slice drop-in, startup ordering and safe cutover. If a workload stops
starting after the drop-in is installed, remove the drop-in, reload the user
manager and start the workload again; the recovery commands are in
`docs/deployment.md`. Example configurations live in `examples/`; the API is
specified in `docs/openapi.yaml`.

## CLI

`ai-hek server` runs the daemon. Running `ai-hek` with no arguments opens the
interactive TUI when stdin/stdout is a terminal (otherwise it prints usage).
Every other management command talks to the running service over its
authenticated REST API and never edits firewall state directly.

```sh
ai-hek server --config /etc/ai-hek/config.yaml
ai-hek check-config --config /etc/ai-hek/config.yaml
ai-hek doctor --config /etc/ai-hek/config.yaml
ai-hek status
ai-hek list
ai-hek unlock TARGET --duration 2h
ai-hek lock TARGET
ai-hek lockdown
ai-hek reload
ai-hek internet enable
ai-hek internet disable
ai-hek version
```

Client commands read the server URL and token from `AI_HEK_URL` and
`AI_HEK_TOKEN`, falling back to `server.listen` and `auth.token_file` in the
configuration. Environment variables `AI_HEK_CONFIG`, `AI_HEK_LISTEN`,
`AI_HEK_LOG_LEVEL` and `AI_HEK_TOKEN` are supported.

## Configuration reload

Live reload is available through `systemctl reload ai-hek` (SIGHUP),
`ai-hek reload`, or the authenticated `POST /api/v1/reload` endpoint. The
running service re-reads its config file without restarting.

Reloadable: targets, network/protected/allowed/DNS/ICMP settings, default
duration, workload unit/slice (when the new unit resolves inside its anchored
slice), DNS resolver settings, management ports, firewall backend display and
logging level. `server.listen` and `auth.*` are restart-only and return a
`restart_required` error if changed.

A reload validates the whole file first, rejects invalid config without
touching the running policy, preserves grants for targets whose network
definition is unchanged, drops grants for removed or changed targets, preserves
the current Internet switch unless `network.internet_enabled` itself changed,
and atomically applies or rolls back the firewall transaction on failure.

## TUI

Run `ai-hek` with no arguments for a minimal terminal interface that needs no
sudo and does not read `/etc/ai-hek`. It connects to `--url` or `AI_HEK_URL`
(default `http://127.0.0.1:8080`; `https://` is supported with normal
certificate verification) and authenticates with `AI_HEK_TOKEN` or
`--token-file` (default `$XDG_CONFIG_HOME/ai-hek/token`, usually
`~/.config/ai-hek/token`).

```sh
install -m 0600 /etc/ai-hek/token ~/.config/ai-hek/token   # or copy your own token
ai-hek --url http://127.0.0.1:8080
```

Keys:
- type to filter targets (matches name, description, addresses, resolved IPs
  and ports); Backspace deletes, Esc clears.
- Up/Down and PageUp/PageDown select a target.
- Left/Right cycle the unlock duration: `default` → `15m` → `1h` → `4h` →
  `24h`. `default` sends no duration, so target/global defaults apply.
- Space locks the selected target or unlocks it with the selected duration.
- Ctrl+T toggles Internet; Ctrl+L locks all targets.
- `q` or Ctrl+C quits and restores the terminal.

The status line shows readiness, firewall backend, workload state and Internet
state; a message line reports action results/errors. The legend wraps on narrow
terminals and stays on one line when the terminal is wide enough. Colours use
the terminal's own foreground/background and standard ANSI colours, so it works
on dark and light themes; `NO_COLOR=1` disables styling.

## Web UI

The service embeds a minimal web interface at `/`; no external assets are
loaded. Sign in with the administrator token to receive an HttpOnly session
cookie and CSRF token. With `auth.session_file` configured, logins survive
service restarts; logout, reaching `session_duration`, or changing the login
token invalidates them. The session file is written atomically with mode
`0600`, contains hashed session IDs and CSRF records, never the raw session ID,
and is bound to a digest of the login token.

The page follows the browser's light/dark colour preference and shows:

- A combined status line: **Ready** (green) or **Not ready** (red), the
  firewall backend (`nftables`), and the workload unit state (`running` or
  `not running`).
- **Internet** toggle and **Lock all** controls.
- Target rows with ports, resolved addresses, per-target DNS status, remaining
  grant time, a duration selector whose default option is labelled `24h`, and
  a fixed-width padlock rocker that slides between locked and unlocked states.
- An always-visible **Activity** log, including explicit `Internet enabled` and
  `Internet disabled` entries.

On narrow/mobile screens the firewall backend and workload details are hidden
so the readiness line and Internet/Lock all controls share one row. Each
target collapses to one line with its name, timeout (duration picker while
locked, remaining time while unlocked), and lock/unlock rocker.

Errors appear as clear single-line messages above the controls. The header
uses a `🛡️` brand mark that is also served as the SVG/PNG favicon and as an
opaque 180×180 `apple-touch-icon` for iOS home-screen shortcuts.

## Security model and limitations

- Unrestricted internet access allows exfiltration through any allowed channel.
- DNS and ICMP are always permitted and can be used for covert communication.
- An agent with root access to an unlocked server can establish persistence or
  use that server as a network pivot.
- IP-based filtering cannot guarantee application-level hostname isolation.
  Shared IPs, CDNs, DNS rebinding and changing DNS answers are documented
  limitations; see `docs/security.md`.
- An unresolved target hostname disables only that target. An unresolved
  protected-network hostname withholds generic internet until it resolves,
  because generic access cannot exclude an unknown address.
- The workload must run inside the anchored slice. Processes outside it, host
  networking containers, and anything started before the baseline was installed
  are not covered.
- ai-hek cannot prevent root on the host from deleting its nftables table. It
  detects the drift, fails readiness and restores the table.

## Development

Go 1.26 or newer is required.

```sh
gofmt -l .
go vet ./...
go test -race ./...
go test -tags kernel ./tests/...   # requires root/CAP_NET_ADMIN; see docs/testing.md
```

Privileged kernel tests are real nftables/cgroup tests and run separately from
mocked unit tests. A skipped test is never reported as passed.

## License

Apache-2.0. See [LICENSE](LICENSE).
