#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Double-click (or run) to remove FindMichi; asks for your password.
if [ -x /usr/local/share/findmichi/uninstall.sh ]; then
  exec /usr/local/share/findmichi/uninstall.sh
fi
echo "FindMichi is not installed."
