#!/bin/sh
# Installs secretclerk as a systemd service with its own users. Run it again to update; that locks the vault.
#   sudo sh install.sh                    the service only
#   sudo sh install.sh --with-agent-user  also creates the user "agent", for your AI programs to run as
# The owner is the user who ran sudo. Set OWNER=name to choose another.
# Undo: see "Uninstall" in README.md
set -eu
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "run this with sudo"; exit 1; }
OWNER=${OWNER:-${SUDO_USER:-}}
case $OWNER in
  ''|root|agent) echo "set OWNER to the user who will own the vault, for example: sudo OWNER=alice sh install.sh"; exit 1 ;;
  *[!a-z0-9_-]*) echo "unexpected user name: $OWNER"; exit 1 ;;
esac
id "$OWNER" >/dev/null
case ${1:-} in ''|--with-agent-user) ;; *) echo "unknown option: $1"; exit 1 ;; esac
[ -x /usr/bin/node ] || { echo "/usr/bin/node is missing: install Node.js 20 or newer from your distribution"; exit 1; }
[ "$(/usr/bin/node -p 'process.versions.node.split(".")[0]')" -ge 20 ] || { echo "Node.js 20 or newer is needed"; exit 1; }

L=/usr/local/lib/secretclerk
for u in secretclerk secretclerk-run; do
  id "$u" >/dev/null 2>&1 || useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$u"
done
getent group secretclerk-agents >/dev/null || groupadd --system secretclerk-agents   # who may use the agent socket
install -d -m 755 -o root -g root "$L"
for f in core.js daemon.js runner.js mcp.js proxy.js; do install -m 644 -o root -g root "src/$f" "$L/$f"; done
install -m 755 -o root -g root src/secretclerk.js "$L/secretclerk.js"
ln -sfn "$L/secretclerk.js" /usr/local/bin/secretclerk
for f in systemd/*; do
  t=/etc/systemd/system/$(basename "$f")
  sed "s/@OWNER@/$OWNER/" "$f" > "$t"
  chown root:root "$t"; chmod 644 "$t"
done

# Programs may no longer read the memory of other programs of the same user, or an agent could read the
# passphrase while you type it. Side effect: strace -p and gdb -p need sudo.
echo 'kernel.yama.ptrace_scope = 1' > /etc/sysctl.d/60-secretclerk.conf
if [ -w /proc/sys/kernel/yama/ptrace_scope ]; then echo 1 > /proc/sys/kernel/yama/ptrace_scope
else echo "WARNING: could not turn on Yama ptrace protection, so programs of the same user may read each other's memory"; fi

if [ "${1:-}" = --with-agent-user ]; then
  id agent >/dev/null 2>&1 || useradd --create-home --home-dir /home/agent --shell /bin/bash --user-group agent
  chmod 700 /home/agent
  usermod --groups secretclerk-agents agent     # exactly this group, nothing else
  t=$(mktemp)
  # use_pty: programs of the agent user never get hold of the owner's own terminal.
  printf 'Defaults:%s use_pty\n%s ALL=(agent) NOPASSWD: ALL\n' "$OWNER" "$OWNER" > "$t"
  visudo -cqf "$t"
  install -m 440 -o root -g root "$t" /etc/sudoers.d/agent-user
  rm -f "$t"
fi

systemctl daemon-reload
systemctl stop secretclerk.service
systemctl enable --now secretclerk-run.socket secretclerk-owner.socket secretclerk.socket secretclerk-proxy.socket
echo "Installed. Next, as $OWNER: secretclerk unlock"
