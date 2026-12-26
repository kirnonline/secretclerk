#!/bin/sh
# Run as the owner after install.sh, not as root: checks that this user cannot reach the vault except through the socket.
set -u
bad=0
check() { if eval "$2"; then echo "ok    $1"; else echo "FAIL  $1"; bad=1; fi; }
secretclerk status || { echo "FAIL  service does not answer"; exit 1; }
pid=$(systemctl show -p MainPID --value secretclerk.service)
check "service runs as secretclerk" '[ "$(ps -o user:20= -p "$pid" | tr -d " ")" = secretclerk ]'
check "vault folder is not readable" '! ls /var/lib/secretclerk >/dev/null 2>&1'
check "service memory and environment are not readable" '! cat /proc/$pid/environ >/dev/null 2>&1'
check "command runner is not reachable directly" '[ ! -w /run/secretclerk-run.sock ]'
check "program files are not writable" '[ ! -w /usr/local/lib/secretclerk/daemon.js ] && [ ! -w /usr/local/bin ]'
check "local proxy refuses a request without a token" '[ "$(node -e "fetch(\"http://127.0.0.1:8377/x/y\").then((r) => console.log(r.status), () => console.log(0))")" = 401 ]'
command -v python3 >/dev/null || { echo "FAIL  python3 is needed for the last check"; exit 1; }
sleep 20 & p=$!
check "programs cannot read each other's memory" '! python3 -c "import sys; m=open(\"/proc/$p/mem\",\"rb\",0); a=int(open(\"/proc/$p/maps\").readline().split(\"-\")[0],16); m.seek(a); m.read(8)" 2>/dev/null'
kill $p
exit $bad
