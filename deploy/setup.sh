#!/usr/bin/env bash
# Installs Dwarpal on a fresh Ubuntu 24.04 server, behind Caddy, which gets and renews the HTTPS certificate.
#
#   sudo bash setup.sh dwarpal.example.com             install, or update to the latest version
#   sudo WITH_NODE=1 bash setup.sh dwarpal.example.com   also install Node.js, for tool servers started with npx
#
# Safe to run again: it never touches /etc/dwarpal/env, /etc/dwarpal/mcp.json or the data in /var/lib/dwarpal.
set -euo pipefail

DOMAIN="${1:-}"
SOURCE="${DWARPAL_SOURCE:-git+https://github.com/s2kumar2007/ZC@product}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

fail() { echo "SETUP FAILED: $*" >&2; exit 1; }
step() { echo; echo "== $*"; }

[ "$(id -u)" = 0 ] || fail "run it with sudo"
[[ "$DOMAIN" =~ ^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$ ]] || fail "give your domain, for example: dwarpal.example.com"
for f in dwarpal.service dwarpal-command Caddyfile; do [ -f "$HERE/$f" ] || fail "$f is missing next to setup.sh"; done
getent hosts "$DOMAIN" >/dev/null || echo "WARNING: $DOMAIN does not point anywhere yet. HTTPS starts working once its DNS record does."

step "System packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -yq python3-venv git curl gnupg ca-certificates ${WITH_NODE:+nodejs npm}
python3 -c 'import sys; sys.exit(sys.version_info < (3, 12))' || fail "Python 3.12 or newer is needed (use Ubuntu 24.04)"

if ! command -v caddy >/dev/null; then
  step "Caddy (web server)"
  curl -1sLf https://dl.cloudsmith.io/public/caddy/stable/gpg.key | gpg --dearmor --yes -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
  curl -1sLf https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt -o /etc/apt/sources.list.d/caddy-stable.list
  chmod o+r /usr/share/keyrings/caddy-stable-archive-keyring.gpg /etc/apt/sources.list.d/caddy-stable.list
  apt-get update -q
  apt-get install -yq caddy
fi

step "Dwarpal"
id dwarpal >/dev/null 2>&1 || useradd --system --home-dir /var/lib/dwarpal --shell /usr/sbin/nologin dwarpal
install -d -o dwarpal -g dwarpal -m 700 /var/lib/dwarpal
install -d -o root -g dwarpal -m 750 /etc/dwarpal
[ -x /opt/dwarpal/bin/python ] || python3 -m venv /opt/dwarpal
/opt/dwarpal/bin/pip install -q --upgrade "dwarpal @ $SOURCE"
/opt/dwarpal/bin/pip install -q --force-reinstall --no-deps "dwarpal @ $SOURCE"  # same version number, newer code
install -m 755 "$HERE/dwarpal-command" /usr/local/bin/dwarpal

if [ ! -f /etc/dwarpal/env ]; then
  install -o root -g root -m 600 /dev/null /etc/dwarpal/env
  cat > /etc/dwarpal/env <<EOF
# Settings and secrets for Dwarpal: one NAME=value per line, no quotes. After a change: sudo systemctl restart dwarpal
DWARPAL_PUBLIC_URL=https://$DOMAIN
# DWARPAL_ALERT_WEBHOOK=
# Secrets that /etc/dwarpal/mcp.json refers to as \${NAME} go here too.
EOF
fi
grep -qx "DWARPAL_PUBLIC_URL=https://$DOMAIN" /etc/dwarpal/env || fail "/etc/dwarpal/env has another DWARPAL_PUBLIC_URL: correct it first"

step "Services"
install -m 644 "$HERE/dwarpal.service" /etc/systemd/system/dwarpal.service
if [ -f /etc/caddy/Caddyfile ] && ! grep -q "Dwarpal" /etc/caddy/Caddyfile; then
  [ -f /etc/caddy/Caddyfile.before-dwarpal ] || cp /etc/caddy/Caddyfile /etc/caddy/Caddyfile.before-dwarpal
fi
if ! grep -q "Dwarpal" /etc/caddy/Caddyfile 2>/dev/null; then  # keep later edits, such as an address limit
  sed "s/DOMAIN/$DOMAIN/" "$HERE/Caddyfile" > /etc/caddy/Caddyfile
fi
grep -q "^$DOMAIN {" /etc/caddy/Caddyfile || fail "/etc/caddy/Caddyfile is for another domain: correct it first"
caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null 2>&1 || fail "/etc/caddy/Caddyfile is not valid"
systemctl daemon-reload
systemctl enable dwarpal caddy
systemctl reload-or-restart caddy

if [ -f /var/lib/dwarpal/home/servers.yaml ]; then
  systemctl restart dwarpal
  echo; echo "Updated. Dashboard: https://$DOMAIN/dashboard"
else
  cat <<EOF

Installed. Two steps are left:

1. Put your tool servers in /etc/dwarpal/mcp.json:
     sudo nano /etc/dwarpal/mcp.json
2. Create the configuration and start. Save the two tokens it shows:
     sudo dwarpal init /var/lib/dwarpal/home --from /etc/dwarpal/mcp.json --watch
     sudo systemctl start dwarpal
EOF
fi
