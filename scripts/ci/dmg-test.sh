#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# CI: mount the dmg, install the pkg, pair through the daemon, connect, full tunnel,
# survive a daemon crash, uninstall with the shipped script, verify the machine is clean.
# usage: dmg-test.sh <dmg> <server-url> <pairing-code>
set -eux
DMG=$1; SERVER=$2; CODE=$3
B=/usr/local/bin/findmichi
# Safety net for the CI runner: the kill switch cuts the runner off from its own control
# channel, so if anything below hangs, lift it by hand after a few minutes.
( sleep 240
  sudo launchctl bootout system/com.findmichi.client 2>/dev/null
  sudo pfctl -a com.apple/250.FindMichi -F all 2>/dev/null
  sudo route -n delete -net 0.0.0.0/1 2>/dev/null
  sudo route -n delete -net 128.0.0.0/1 2>/dev/null
) >/dev/null 2>&1 &
WATCHDOG=$!
snap() { netstat -rn -f inet | grep -v utun | grep -vE '([0-9a-f]{1,2}:){5}[0-9a-f]{1,2}' | awk '{print $1,$2,$4}' | sort; sudo pfctl -a com.apple/250.FindMichi -sr 2>/dev/null || true; scutil --dns | grep nameserver | sort -u; }
snap > before.txt

hdiutil attach "$DMG" -mountpoint /tmp/fmdmg -nobrowse -readonly
ls -la /tmp/fmdmg
for f in FindMichi.pkg README.txt "Uninstall FindMichi.command"; do test -e "/tmp/fmdmg/$f"; done
sudo installer -pkg /tmp/fmdmg/FindMichi.pkg -target /
hdiutil detach /tmp/fmdmg
test -x $B; test -d /Applications/FindMichi.app; test -f /Library/LaunchAgents/com.findmichi.tray.plist
sleep 3
sudo $B status | tee st0.txt
grep -q unpaired st0.txt
echo 'PASS dmg installed: pkg, app, daemon (waiting for pairing), login item'

# the test server is plain http: allow it for the daemon only in this test
P=/Library/LaunchDaemons/com.findmichi.client.plist
sudo /usr/libexec/PlistBuddy -c "Add :EnvironmentVariables dict" -c "Add :EnvironmentVariables:FINDMICHI_ALLOW_HTTP string 1" $P
sudo launchctl bootout system/com.findmichi.client; sleep 1
sudo launchctl bootstrap system $P; sleep 3
sudo $B pair "$SERVER" "$CODE" | tee pair.txt
grep -q 'service connects now' pair.txt
# a new device routes everything through the server by default; the runner must keep its
# own connection, so turn the exit off right away
sleep 3
sudo $B exit off
sleep 5
sudo $B status | tee st.txt
grep -q 'state:     connected' st.txt
IF=$(ifconfig -l | tr ' ' '\n' | grep utun | while read -r i; do ifconfig "$i" | grep -q 'inet 10.88.' && echo "$i"; done)
echo "tunnel interface $IF"
ping -c 3 10.88.0.1
ok=0
for _ in 1 2 3 4 5; do dig +noall +answer +time=3 @10.88.0.1 example.com A | grep -E 'IN[[:space:]]+A[[:space:]]' && { ok=1; break; }; sleep 2; done
[ "$ok" = 1 ] || { dig +time=3 @10.88.0.1 example.com A || true; exit 1; }
echo 'PASS paired through the daemon, connected, gateway ping, tunnel DNS'

sudo $B exit on; sleep 3
netstat -rn -f inet | grep -E "^(0/1|128.0/1)" | tee r.txt; grep -q "$IF" r.txt
sudo pfctl -a com.apple/250.FindMichi -sr | tee pf.txt; grep -q 'block return out quick all' pf.txt
echo 'PASS full tunnel: routes, pf kill switch'

# crash: launchd restarts the daemon, it reconnects, the kill switch never lets traffic out
sudo pkill -9 -f "$B up"
for _ in $(seq 1 40); do sleep 2; sudo $B status 2>/dev/null | grep -q 'state:     connected' && break; done
sudo $B status | grep -q 'state:     connected'
echo 'PASS daemon crash: restarted and reconnected'

sudo /usr/local/share/findmichi/uninstall.sh
test ! -e $B; test ! -e /Applications/FindMichi.app; test ! -e $P; test ! -e /Library/LaunchAgents/com.findmichi.tray.plist
test ! -e "/Library/Application Support/FindMichi"; test ! -e /usr/local/share/findmichi
sudo launchctl print system/com.findmichi.client >/dev/null 2>&1 && exit 1
netstat -rn -f inet | grep -qE "^(0/1|128.0/1)" && exit 1
pgrep -x findmichi-tray && exit 1
ifconfig | grep -q 'inet 10.88.' && exit 1
snap > after.txt
diff before.txt after.txt
curl -sf -m 20 -o /dev/null https://github.com
true
kill $WATCHDOG 2>/dev/null || true
echo 'PASS uninstalled cleanly: files, daemon, routes, pf, DNS; network works'
