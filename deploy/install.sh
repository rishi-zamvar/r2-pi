#!/bin/sh
# Install or update the R2 privacy core on the Pi. Idempotent. Run as root from a checkout of this repo:
#   sudo sh deploy/install.sh
# Never prompts. Owner-only values live in /etc/r2 and are never committed:
#   /etc/r2/claude.env  CLAUDE_CODE_OAUTH_TOKEN=...   (from `claude setup-token`)
#   /etc/r2/vault.env   R2_NTFY_TOPIC=...             (private ntfy topic; readable by root and r2vault only)
set -eu
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
REPO=$(cd "$(dirname "$0")/.." && pwd)
D=$REPO/deploy

# put SRC DST MODE [OWNER]: install a file, keeping the first version we replaced as DST.r2bak.
put() {
  if [ -e "$2" ] && ! cmp -s "$1" "$2" && [ ! -e "$2.r2bak" ]; then cp -p "$2" "$2.r2bak"; fi
  install -m "$3" -o "${4:-root}" -g "${5:-root}" "$1" "$2"
}

# link TARGET LINK: make LINK a symlink to TARGET, keeping the first real file we replaced as LINK.r2bak.
link() {
  if [ ! -L "$2" ] && [ -e "$2" ] && [ ! -e "$2.r2bak" ]; then cp -p "$2" "$2.r2bak"; fi
  ln -sf "$1" "$2"
}

echo "== packages"
missing=""
for p in bubblewrap socat git rsync curl nftables python3-venv sudo; do
  dpkg -s "$p" >/dev/null 2>&1 || missing="$missing $p"
done
[ -z "$missing" ] || { apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q $missing; }

echo "== users"
getent group r2sock >/dev/null || groupadd --system r2sock
id r2 >/dev/null 2>&1 || useradd --create-home --shell /bin/bash r2
id claude >/dev/null 2>&1 || useradd --system --create-home --home-dir /home/claude --shell /bin/bash claude
id r2vault >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin r2vault
usermod -aG r2sock r2
usermod -aG r2sock claude

echo "== directories"
install -d -m 0755 -o root -g root /srv/r2 /etc/r2 /etc/r2/guardrails /etc/claude-code
install -d -m 0700 -o r2vault -g r2vault /srv/r2/vault
install -d -m 0750 -o claude -g claude /srv/r2/guardrail-inbox
install -d -m 0700 -o root -g root /srv/r2/guardrail-applied
# o+x only: vaultd (r2vault) must enter Claude's cwd to run `r2-secret run` commands there.
install -d -m 0751 -o claude -g claude /srv/r2/work
install -d -m 0750 -o claude -g claude /srv/r2/work/strategies
# setgid: sockets get group r2sock; sticky: nobody can unlink another user's socket.
T=$(mktemp)
echo "d /run/r2 3770 root r2sock -" > "$T" && put "$T" /etc/tmpfiles.d/r2.conf 0644
systemd-tmpfiles --create /etc/tmpfiles.d/r2.conf
# Same rules on disk for flags that must survive a reboot (the trading freeze). /var/lib/r2 itself stays 0755.
install -d -m 0755 -o root -g root /var/lib/r2
install -d -m 3770 -o root -g r2sock /var/lib/r2/flags
[ ! -e /run/r2/trading.freeze ] || mv -n /run/r2/trading.freeze /var/lib/r2/flags/  # carry a stop over from the old path

echo "== code in /opt/r2 (root-owned git repo)"
install -d -m 0755 -o root -g root /opt/r2
rsync -a --delete --chown=root:root --chmod=Du=rwx,Dgo=rx,Fu=rw,Fgo=r \
  --exclude /venv --exclude /deploy --exclude /.git --exclude /.gitignore --exclude .venv --exclude __pycache__ --exclude '*.egg-info' \
  "$REPO/core/" /opt/r2/
printf 'venv/\n__pycache__/\n*.egg-info/\n' > /opt/r2/.gitignore
# Guardrail files live in the /opt/r2 repo so owner-approved patches cover them (symlinked below).
install -d -m 0755 -o root -g root /opt/r2/deploy
for f in managed-settings.json managed-mcp.json system.md trading.toml trading-rules.md; do install -m 0644 -o root -g root "$D/$f" "/opt/r2/deploy/$f"; done
[ -d /opt/r2/.git ] || git -C /opt/r2 init -q
git -C /opt/r2 add -A
git -C /opt/r2 -c user.name=r2-install -c user.email=r2-install@localhost commit -q -m "install $(date -u +%FT%TZ)" >/dev/null || true
# Re-apply owner-approved guardrail patches that the sync above overwrote, oldest first.
for p in /srv/r2/guardrail-applied/*.patch; do
  [ -f "$p" ] || continue
  if git -C /opt/r2 apply --check "$p" 2>/dev/null; then
    git -C /opt/r2 apply "$p" && git -C /opt/r2 add -A &&
      git -C /opt/r2 -c user.name=r2-install -c user.email=r2-install@localhost commit -q -m "reapply $(basename "$p")" >/dev/null
  else
    echo "NOTICE: $p no longer applies; skipped"
    # best effort: tell the owner's phone too (the topic is read in a subshell and never printed)
    ( set -a; [ -r /etc/r2/vault.env ] && . /etc/r2/vault.env; /opt/r2/venv/bin/python -I -c \
      "import sys; from r2core.approvals import notify; notify(*sys.argv[1:])" "R2 guardrail update" \
      "$(basename "$p") no longer applies after install; skipped" ) >/dev/null 2>&1 || true
  fi
done
[ -x /opt/r2/venv/bin/python ] || python3 -m venv /opt/r2/venv
/opt/r2/venv/bin/pip install -q -e '/opt/r2[test,runner]'
chown -R root:root /opt/r2
ln -sf /opt/r2/venv/bin/r2 /usr/local/bin/r2
ln -sf /opt/r2/venv/bin/r2-secret /usr/local/bin/r2-secret

echo "== vault identity"
if [ ! -s /srv/r2/vault/identity.txt ]; then
  sudo -u r2vault sh -c 'umask 077 && /opt/r2/venv/bin/python -I -c "from pyrage import x25519; print(x25519.Identity.generate())" \
    > /srv/r2/vault/identity.tmp && mv /srv/r2/vault/identity.tmp /srv/r2/vault/identity.txt'
fi
chown r2vault:r2vault /srv/r2/vault/identity.txt && chmod 0600 /srv/r2/vault/identity.txt

echo "== Claude Code: the CLI bundled with the Agent SDK (root-owned, never self-updates)"
ln -sf "$(/opt/r2/venv/bin/python -I -c 'import claude_agent_sdk, os; print(os.path.dirname(claude_agent_sdk.__file__))')/_bundled/claude" /usr/local/bin/claude
/usr/local/bin/claude --version

echo "== settings and owner files"
link /opt/r2/deploy/managed-settings.json /etc/claude-code/managed-settings.json
link /opt/r2/deploy/managed-mcp.json /etc/claude-code/managed-mcp.json
link /opt/r2/deploy/system.md /etc/r2/guardrails/system.md
link /opt/r2/deploy/trading.toml /etc/r2/guardrails/trading.toml
link /opt/r2/deploy/trading-rules.md /etc/r2/guardrails/trading-rules.md
put "$D/r2.nft" /etc/r2/r2.nft 0644
[ -e /etc/r2/claude.env ] || : > /etc/r2/claude.env
chown root:root /etc/r2/claude.env && chmod 0600 /etc/r2/claude.env  # systemd reads it as root
grep -q '^CLAUDE_CODE_OAUTH_TOKEN=.' /etc/r2/claude.env ||
  echo "NOTICE: no Claude token. Run 'claude setup-token' and add CLAUDE_CODE_OAUTH_TOKEN=... to /etc/r2/claude.env, then: systemctl restart r2-runner"
# The topic must stay out of Claude's reach, or Claude could approve its own requests.
[ -e /etc/r2/r2.env ] && [ ! -e /etc/r2/vault.env ] && mv /etc/r2/r2.env /etc/r2/vault.env
[ -e /etc/r2/vault.env ] || printf '# Private ntfy topic for alerts and approvals (owner sets it):\n# R2_NTFY_TOPIC=\n' > /etc/r2/vault.env
chown root:r2vault /etc/r2/vault.env && chmod 0640 /etc/r2/vault.env
grep -q '^R2_NTFY_TOPIC=.' /etc/r2/vault.env || echo "NOTICE: no R2_NTFY_TOPIC in /etc/r2/vault.env; approvals will deny until it is set."
echo "R2_OWNER_UIDS=$(id -u r2)" > /etc/r2/vaultd.env
echo "R2_BIND=$(tailscale ip -4 2>/dev/null | head -1 || true)" > /etc/r2/gateway.env

echo "== sudoers: r2vault may run commands as claude (claude gets no sudo)"
printf '# R2: vaultd runs commands as claude with secrets in env only\nr2vault ALL=(claude) SETENV: NOPASSWD: ALL\n' > "$T"
visudo -cqf "$T"
put "$T" /etc/sudoers.d/r2 0440 && rm -f "$T"

echo "== nftables (table inet r2 only)"
nft -f /etc/r2/r2.nft

echo "== units"
for u in r2-vaultd.service r2-proxy.service r2-runner.service r2-gateway.service r2-guardrail.path r2-guardrail.service r2-strategy.service r2-strategy.timer; do
  put "$D/$u" "/etc/systemd/system/$u" 0644
done
systemctl daemon-reload
systemctl enable -q r2-vaultd r2-proxy r2-runner r2-gateway r2-guardrail.path r2-strategy.timer
systemctl restart r2-vaultd r2-proxy r2-runner r2-gateway
systemctl start r2-guardrail.path r2-strategy.timer
echo "NOTICE: Robinhood MCP (owner, once): log in as claude with 'sudo -u claude -H claude', then /mcp > robinhood-trading > Authenticate."
echo "  Then ask it to call get_trade_approval_setting. If customer_approval_required is on, every order also waits in the"
echo "  Robinhood app; turn it off for the Agentic account if you want auto orders. The Agentic account balance is the hard cap."
echo "== done"
