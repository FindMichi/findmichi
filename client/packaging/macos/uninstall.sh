#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Removes FindMichi completely: menu-bar app, daemon, routes, DNS, pf rules and (unless
# --keep-data) the device key. Usage: sudo /usr/local/share/findmichi/uninstall.sh
if [ "$(id -u)" != 0 ]; then
  exec sudo "$0" "$@"
fi
keep=""
[ "${1:-}" = "--keep-data" ] && keep=1
uid=$(/usr/bin/stat -f %u /dev/console 2>/dev/null)
if [ -n "$uid" ] && [ "$uid" != 0 ]; then
  /bin/launchctl bootout "gui/$uid/com.findmichi.tray" 2>/dev/null
fi
if [ -x /usr/local/bin/findmichi ]; then
  if [ -n "$keep" ]; then
    /usr/local/bin/findmichi teardown
  else
    /usr/local/bin/findmichi teardown --purge
  fi
fi
/bin/rm -f /Library/LaunchAgents/com.findmichi.tray.plist /Library/LaunchDaemons/com.findmichi.client.plist /var/log/findmichi.log
/bin/rm -rf /Applications/FindMichi.app /usr/local/bin/findmichi /usr/local/share/findmichi
/usr/sbin/pkgutil --forget com.findmichi.client >/dev/null 2>&1
echo "FindMichi was removed. Revoke this device in your FindMichi panel if you will not use it again."
