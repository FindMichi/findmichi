#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# FindMichi installer. Read it before running. It only talks to the container registry
# through Docker; it never contacts any FindMichi service.
#   sh install.sh vpn.example.org px.example.org [acme-email]
set -eu

PANEL="${1:-}"; PROXY="${2:-}"; EMAIL="${3:-}"
DIR="${FM_DIR:-/opt/findmichi}"
valid_host() { printf '%s' "$1" | grep -Eq '^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$'; }
if [ -z "$PANEL" ] || [ -z "$PROXY" ] || ! valid_host "$PANEL" || ! valid_host "$PROXY"; then
  echo "usage: sh install.sh <panel-host> <proxy-host> [acme-email]" >&2; exit 2
fi
command -v docker >/dev/null 2>&1 || { echo "Docker is required: https://docs.docker.com/engine/install/" >&2; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "Docker Compose v2 is required." >&2; exit 1; }

umask 077
mkdir -p "$DIR"
SRC="$(cd "$(dirname "$0")" && pwd)"
cp "$SRC/compose.yaml" "$DIR/compose.yaml"
if [ ! -f "$DIR/.env" ]; then
  gen() { head -c 48 /dev/urandom | base64 | tr -d '/+=\n' | cut -c1-48; }
  {
    echo "FM_PANEL_HOST=$PANEL"
    echo "FM_PROXY_PUBLIC_HOST=$PROXY"
    echo "FM_ACME_EMAIL=$EMAIL"
    echo "FM_SECRET_KEY=$(gen)"
    echo "FM_SETUP_TOKEN=$(gen)"
    echo "FM_EXIT_DEFAULT=true"
    echo "FM_EXIT_BLOCK_PORTS=25"
  } > "$DIR/.env"
  chmod 600 "$DIR/.env"
fi
cd "$DIR"
docker compose pull
docker compose up -d
echo
echo "FindMichi is starting at https://$PANEL"
echo "Your one-time setup token is FM_SETUP_TOKEN in $DIR/.env (readable by root only)."
