#!/bin/sh
# Safe, read-only coexistence check for firewalld-managed hosts.
# ai-hek does not add, reload or edit firewalld rules. It always enforces with
# its own table, inet ai_hek, alongside firewalld's inet firewalld table.
set -eu

if ! command -v firewall-cmd >/dev/null 2>&1; then
    echo "firewall-cmd not found; use native nftables mode instead." >&2
    exit 1
fi

state=$(firewall-cmd --state 2>&1 || true)
echo "firewalld state: $state"
if [ "$state" != "running" ]; then
    echo "firewalld is not running; no firewalld-specific setup is required." >&2
    exit 1
fi

backend=nftables
if [ -r /etc/firewalld/firewalld.conf ]; then
    configured=$(sed -n 's/^[[:space:]]*FirewallBackend=//p' /etc/firewalld/firewalld.conf | tail -n 1)
    [ -n "$configured" ] && backend=$configured
fi
echo "firewalld backend: $backend"
if [ "$backend" != "nftables" ]; then
    echo "ai-hek requires the nftables firewalld backend for coexistence." >&2
    exit 1
fi

echo "active zones (read-only):"
firewall-cmd --get-active-zones 2>&1 || true

if [ "$(id -u)" -eq 0 ]; then
    if nft list table inet firewalld >/dev/null 2>&1; then
        echo "table inet firewalld is present; ai-hek will not modify it."
    else
        echo "table inet firewalld is not visible; continuing is still safe." >&2
    fi
fi

cat <<'EOF'

No firewalld changes were made and none are required.
Remember:
  - Do not reload or restart firewalld merely to apply ai-hek policy.
  - If ai-hek's API is fronted by an HTTPS reverse proxy, add the proxy port to
    server.management_ports so the workload cannot reach the API through it.
  - Keep ai-hek's grants out of firewalld permanent/runtime configuration.
EOF
