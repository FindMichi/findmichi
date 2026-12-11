#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Fails if any forbidden string appears in tracked files or in the given build
# artifacts (binaries, zips, image filesystem exports). The patterns are stored
# base64-encoded so this script does not itself contain them.
#
# Usage: scripts/banned-strings.sh [--self-test] [artifact-or-dir ...]
set -euo pipefail

PATTERNS_B64=(
  "dGF5ZW50dQ=="              # private project name (any case)
  "MTMwXC42MVwuMjM0XC4yMTU="  # private server address (regex, dots escaped)
  "aXBpZnk="                  # third-party IP lookup service
)

decode() { printf '%s' "$1" | base64 -d; }
regex=""
for p in "${PATTERNS_B64[@]}"; do
  d="$(decode "$p")"
  regex="${regex:+$regex|}$d"
done

scan_dir() { grep -RIlaiE --binary-files=text "$regex" "$1" 2>/dev/null || true; }

if [[ "${1:-}" == "--self-test" ]]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  for p in "${PATTERNS_B64[@]}"; do
    d="$(decode "$p" | sed 's/\\//g')"
    printf 'x%sx\n' "$(printf '%s' "$d" | tr '[:lower:]' '[:upper:]')" > "$tmp/planted.txt"
    if [[ -z "$(scan_dir "$tmp")" ]]; then
      echo "self-test FAILED: planted pattern not detected" >&2
      exit 1
    fi
  done
  printf 'clean\n' > "$tmp/planted.txt"
  [[ -z "$(scan_dir "$tmp")" ]] || { echo "self-test FAILED: false positive" >&2; exit 1; }
  echo "banned-strings self-test passed"
  exit 0
fi

hits=""
if [[ $# -eq 0 ]]; then
  # tracked files only (git metadata such as commit authors is not part of the code)
  while IFS= read -r -d '' f; do
    if grep -IqaiE --binary-files=text "$regex" "$f" 2>/dev/null; then hits+="$f"$'\n'; fi
  done < <(git ls-files -z)
else
  for a in "$@"; do
    if [[ -d "$a" ]]; then hits+="$(scan_dir "$a")"; elif grep -qaiE "$regex" "$a"; then hits+="$a"$'\n'; fi
  done
fi
if [[ -n "${hits//[$'\n']/}" ]]; then
  echo "Forbidden strings found in:" >&2
  printf '%s' "$hits" >&2
  exit 1
fi
echo "banned-strings: clean"
