#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Verifies SPDX headers: AGPL-3.0-only under server/, Apache-2.0 in other code folders.
set -euo pipefail
fail=0
while IFS= read -r f; do
  case "$f" in
    server/*) want="AGPL-3.0-only" ;;
    *) want="Apache-2.0" ;;
  esac
  if ! head -n 3 "$f" | grep -q "SPDX-License-Identifier: $want"; then
    echo "missing/incorrect SPDX header ($want): $f" >&2
    fail=1
  fi
done < <(git ls-files '*.go' '*.ts' '*.js' '*.css' '*.sh' | grep -v -E '(^|/)(node_modules|extbundle)/')
exit $fail
