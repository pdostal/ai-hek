# Deployment

ai-hek runs as a system-level systemd service and enforces policy for one
workload unit running in a user or system systemd slice. It is designed for a
Linux host with cgroup v2, nftables (with `socket cgroupv2` and conntrack label
support), systemd, and either native nftables or firewalld using its nftables
backend. Rootless Podman with Pasta works when conmon, Pasta and the container
live in the anchored slice.

## 1. Install files

```sh
useradd --system --no-create-home --shell /usr/sbin/nologin ai-hek
install -d -o root -g ai-hek -m 0750 /etc/ai-hek
install -m 0755 ai-hek-linux-amd64 /usr/local/bin/ai-hek
install -m 0644 examples/config.yaml /etc/ai-hek/config.yaml
ai-hek generate-token > /etc/ai-hek/token
chown root:ai-hek /etc/ai-hek/token
chmod 0640 /etc/ai-hek/token
install -m 0644 systemd/ai-hek.service /etc/systemd/system/ai-hek.service
```

Edit `/etc/ai-hek/config.yaml` for your host. Do not commit the real token,
hostnames or unit names. `ai-hek check-config --config /etc/ai-hek/config.yaml`
validates the file without touching the firewall.

Verify and start:

```sh
systemd-analyze verify systemd/ai-hek.service
systemctl daemon-reload
systemctl enable --now ai-hek.service
systemctl status ai-hek.service
ai-hek doctor --config /etc/ai-hek/config.yaml
curl -fsS http://127.0.0.1:8080/readyz
```

`GET /healthz` is liveness. `GET /readyz` is 200 only when the anchored slice
exists, the configured unit cgroup is inside it, `inet ai_hek` reads back from
the kernel, and the last apply succeeded. Client commands (`ai-hek status`,
`unlock`, `lock`, `lockdown`, `internet ...`) talk to the running API using
`AI_HEK_URL` (default derived from `server.listen`) and `AI_HEK_TOKEN` or
`auth.token_file`. They never edit firewall state directly.

The shipped unit uses `RuntimeDirectory=ai-hek` and `StateDirectory=ai-hek`,
which create `/run/ai-hek` (mode 0755) and `/var/lib/ai-hek` (mode 0700) owned
by the service user. `/run/ai-hek/ready` is the readiness marker; the example
configuration keeps persistent web sessions in
`/var/lib/ai-hek/sessions.json`.

## 2. Anchor the workload cgroup

nftables `socket cgroupv2` rules resolve the cgroup path to a numeric cgroup ID
at rule load time and do not follow a recreated cgroup. The workload therefore
must live in a slice that stays alive across workload restarts.

The shipped user units are generic examples:

- `examples/systemd/ai-hek-workload-anchor.service` stays active in
  `ai-hek-workload.slice` and keeps the slice cgroup present.
- `examples/systemd/workload.service.d/10-ai-hek.conf` moves the workload unit
  into `ai-hek-workload.slice`, binds it to the anchor, and blocks startup until
  `ai-hek wait-ready` sees the baseline table installed.

For a user-scope workload:

```sh
install -d -m 0755 ~/.config/systemd/user/ai-hek-workload-anchor.service.d ~/.config/systemd/user/workload.service.d
install -m 0644 examples/systemd/ai-hek-workload-anchor.service ~/.config/systemd/user/
install -m 0644 examples/systemd/workload.service.d/10-ai-hek.conf ~/.config/systemd/user/workload.service.d/
systemctl --user daemon-reload
systemctl --user enable --now ai-hek-workload-anchor.service
```

Rename `workload.service` in the drop-in to the real unit. For a Quadlet
container, place the drop-in under `~/.config/systemd/user/<unit>.service.d/`
and verify that systemd actually loads it with `systemctl --user cat <unit>` and
`systemctl --user show <unit> -p Slice,ControlGroup`. Dashed slice names are
nested by systemd (for example `ai-hek-workload.slice` may appear as
`…/ai.slice/ai-hek.slice/ai-hek-workload.slice`); ai-hek discovers the real
cgroup directory and uses that path and level in its rule.

`ai-hek doctor` lists the anchor cgroup, whether the unit cgroup is inside it,
and any visible Pasta/conmon processes.

### Startup order and cutover

At boot the order that matters is:

1. Host firewall (firewalld or native nftables).
2. The user manager and the anchor unit (so the slice cgroup exists).
3. `ai-hek.service` applies the baseline and writes `/run/ai-hek/ready`.
4. The workload unit's `ExecStartPre=/usr/local/bin/ai-hek wait-ready` returns
   and the workload starts inside the anchored slice.
5. The workload's containers, conmon and Pasta inherit that slice.

Moving a running workload into the anchored slice takes effect when that unit
is restarted. The baseline table can be installed before the unit moves:
ai-hek matches the anchor slice, not the unit, so when the unit starts inside
the slice it is filtered immediately and there is no unfiltered window. Do not
move a unit while `ai-hek.service` is stopped; `wait-ready` prevents the unit
from starting without the baseline if it uses the shipped drop-in.

`ai-hek` never restarts or modifies the workload unit itself.

## 3. Firewalld coexistence

When firewalld is active and using its nftables backend, ai-hek still enforces
only in its own table:

- `inet firewalld` belongs to firewalld. ai-hek never reloads firewalld, never
  edits its zones, policies or runtime/permanent config, and never calls
  `firewall-cmd` to add or remove ai-hek rules.
- `inet ai_hek` belongs to ai-hek. Firewalld's nftables backend does not touch
  custom tables on `firewall-cmd --reload` or service restart. ai-hek's chains
  run at `filter - 10`, just before firewalld's chains at `filter + 10`.
- Accepting a packet in ai-hek does not bypass firewalld: the packet still
  traverses firewalld's chains. A drop in firewalld wins. ai-hek can narrow
  host policy, never widen it. If firewalld blocks a destination, unlocking a
  target will not make it reachable.
- ai-hek never uses `notrack`, packet marks or conntrack marks. It uses
  conntrack label bit 127 for workload flow gating.
- `examples/firewalld-setup.sh` is a read-only check for a firewalld host. It
  makes no changes.
- `firewall-cmd --complete-reload` can discard conntrack state and break
  existing connections. That fails closed and is outside normal operation. Do
  not run it just to apply ai-hek policy.

Do not enable a competing `nftables.service` alongside firewalld. With native
nftables, keep the host's own table separate from `ai_hek` and never use
`flush ruleset`; see `examples/nftables.conf`.

If the table ever disappears (manual deletion, third-party tool), `ai-hek`
detects the missing table on its health check, marks itself not ready and
reinstalls it. It cannot prevent a root user from deleting it.

## 4. API exposure

The default listener is `127.0.0.1:8080`. Management clients and Home Assistant
should reach it over a private network or through a reverse proxy that
terminates HTTPS. Set `server.management_ports` to include the API port and,
when a reverse proxy forwards API traffic, the proxy's local TCP port. Those
ports on local host addresses are hard-dropped for the workload before any
grant or DNS rule, so an unlocked target can never expose the API.

The API uses Bearer tokens for automation and HttpOnly session cookies for the
web UI. Session cookies are marked `Secure` when the request is TLS or carries
`X-Forwarded-Proto: https`. Set `server.listen` to localhost when using a local
proxy. Set `auth.session_file` (for example `/var/lib/ai-hek/sessions.json`)
to keep logins across service restarts; the shipped unit provides
`/var/lib/ai-hek` via `StateDirectory=ai-hek`. Leave it empty for memory-only
sessions. Persisted sessions are stored `0600`, bound to a digest of the login
token, and invalidated by logout or token rotation.

### Web UI

The embedded UI is served at `/` and uses no external assets. It includes:

- Token sign-in, then a combined readiness/status line with **Ready** or
  **Not ready**, the firewall backend, and the workload unit state.
- **Internet** toggle and **Lock all** actions.
- Target rows with ports, resolved addresses, per-target DNS status, remaining
  grant time, a duration picker whose default option is labelled `24h`, and a
  fixed-width animated padlock rocker to lock or unlock. Unresolved targets
  have the rocker disabled and cannot be unlocked.
- An always-visible Activity log; Internet toggles are recorded as
  `Internet enabled` or `Internet disabled`.
- Light/dark colours that follow the browser's `prefers-color-scheme`, and a
  `🛡️` header mark also served as `/static/favicon.svg`,
  `/static/favicon-32x32.png` and the 180×180
  `/static/apple-touch-icon.png` for iOS home-screen shortcuts.
- A compact mobile layout below 600px: firewall/workload details are hidden so
  the readiness status and Internet/Lock all buttons stay on one row, and each
  target is one line with name, timeout and lock/unlock rocker.

The page reflects live state; there is no separate save step. Unresolved
target DNS only disables that target row and does not affect generic internet.
Unresolved protected-network DNS still withholds generic internet.

### Terminal UI

Run `ai-hek` with no arguments on a terminal; `ai-hek server` is the daemon
command. The TUI needs no root privileges and does not read `/etc/ai-hek`:

- Base URL: `--url` or `AI_HEK_URL`, default `http://127.0.0.1:8080`.
  Plain `http://` and `https://` (with normal certificate verification) are
  supported.
- Token: `AI_HEK_TOKEN`, `--token-file`, or `$XDG_CONFIG_HOME/ai-hek/token`
  (usually `~/.config/ai-hek/token`).
- Filtering: type to filter targets; Backspace deletes; Esc clears.
- Selection: Up/Down or PageUp/PageDown.
- Duration: Left/Right cycle `default`, `15m`, `1h`, `4h`, `24h`; `default`
  omits the duration so target/global defaults apply.
- Space locks or unlocks the selected target.
- Ctrl+T toggles Internet; Ctrl+L runs lockdown; `q` or Ctrl+C quits.

The status line shows readiness, firewall backend, workload state and Internet
state above the target list. It uses terminal-default colours plus standard
ANSI colours/reverse video to remain readable on light and dark terminals, and
honours `NO_COLOR`. The key legend is one line when the terminal is wide enough
and wraps otherwise.

## 5. LAN access to the web UI and API

By default the API listens only on `127.0.0.1:8080`. To use the UI from other
machines on a trusted LAN, set `server.listen: "0.0.0.0:8080"` and open the
port in the host firewall. With firewalld, add it at runtime and permanently
without reloading firewalld:

```sh
sudo firewall-cmd --zone=public --add-port=8080/tcp
sudo firewall-cmd --zone=public --permanent --add-port=8080/tcp
sudo firewall-cmd --zone=public --list-ports
```

Then restart `ai-hek.service`. This exposes the admin interface over plain
HTTP: the login token and session cookie are readable by anyone who can sniff
the LAN. Prefer HTTPS termination on a reverse proxy and list its local port
in `server.management_ports` so the workload can never reach it.

The workload itself still cannot reach the API: local host addresses on the
listen port and management ports are hard-dropped for the controlled cgroup,
even when the listener is bound to `0.0.0.0`.

## 6. Recovery: workload fails to start

Install the workload drop-in only **after** `ai-hek.service` is active and the
readiness marker exists:

```sh
ai-hek wait-ready --timeout=5s
sudo systemctl status ai-hek.service
```

Installing or reloading a drop-in that changes `Slice=` or unit dependencies
can stop an already-running unit; treat the cutover as a planned restart of
the workload. Never install the drop-in while `ai-hek.service` is stopped: its
`ExecStartPre=ai-hek wait-ready` will block the workload for 60 seconds and
fail, and systemd may restart-loop it.

If the workload fails to start or stops unexpectedly, run this on the host
from an outside terminal (LAN SSH or console):

```sh
rm -f ~/.config/systemd/user/<workload-unit>.service.d/10-ai-hek.conf
rmdir ~/.config/systemd/user/<workload-unit>.service.d 2>/dev/null || true
systemctl --user daemon-reload
systemctl --user reset-failed <workload-unit>.service
systemctl --user start <workload-unit>.service
systemctl --user status <workload-unit>.service --no-pager
```

This returns the unit to its original slice and removes the readiness gate.
Also check `systemctl is-active ai-hek.service` and
`journalctl -u ai-hek.service -n 50 --no-pager`. To turn ai-hek off completely,
run `sudo systemctl disable --now ai-hek.service`; never disable firewalld or
flush nftables to recover a workload.

## 7. Upgrade, stop, uninstall

- **Upgrade:** verify the downloaded release with `SHA256SUMS`, replace
  `/usr/local/bin/ai-hek`, then `systemctl restart ai-hek`. The old table stays
  in the kernel while ai-hek restarts; the new start atomically replaces it
  with baseline restrictions, no grants, and internet reset to the configured
  default. Temporary grants are never restored.
- **Live reload:** edit the config file, validate with
  `ai-hek check-config --config /etc/ai-hek/config.yaml` if desired, then run
  `sudo systemctl reload ai-hek` (`ExecReload=/bin/kill -HUP $MAINPID`),
  `ai-hek reload`, or `POST /api/v1/reload`. Reloadable fields include targets,
  `network`, `access.default_duration`, `workload`, `dns`, `logging.level`,
  `server.management_ports` and `firewall.backend` display. `server.listen` and
  `auth.*` require a restart (`restart_required`, HTTP 409). Invalid config is
  rejected (`invalid_config`, HTTP 422) and leaves the running policy and
  state unchanged. Unchanged target grants survive; grants for removed targets
  or changed address/port definitions are revoked. The current Internet switch
  is preserved unless `network.internet_enabled` changed in the file. Reload
  serialises with API mutations and atomically applies the new table with
  rollback on failure.
- **Clean stop:** ai-hek atomically replaces the table with baseline-only,
  internet-off state and removes `/run/ai-hek/ready`. Existing grants are
  cleared. The kernel table remains, so protected networks and target
  reservations survive the daemon being stopped.
- **Crash:** the last applied table remains; grant elements expire via kernel
  timeouts. Generic internet permission is capped by the earliest resolved
  protected/target DNS validity, so a dead daemon fails closed when resolved
  DNS-backed targets or protected names exist. An unresolved target alone does
  not withhold internet.
- **Uninstall:** stop and disable the service first, remove the unit and
  drop-ins, then remove only the ai-hek table as root: `nft delete table inet
  ai_hek`. Never flush the full ruleset.
- **Token rotation:** replace `/etc/ai-hek/token` (or `AI_HEK_TOKEN`), restart
  the service; all web sessions become invalid, including persisted ones,
  because session records are bound to the token digest.

Release downloads never install or restart anything by themselves.
