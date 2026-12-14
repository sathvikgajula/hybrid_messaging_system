#!/bin/bash
# Double-clickable Sealed private preview launcher (macOS).
# Works both from deploy/preview/ inside the repo and from build/preview-package/.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
if [[ -f "$HERE/../../deploy/preview/run_preview_stack.sh" ]]; then
  ROOT="$(cd "$HERE/../.." && pwd)"
elif [[ -f "$HERE/deploy/preview/run_preview_stack.sh" ]]; then
  ROOT="$HERE"
else
  echo "Cannot locate Sealed repository root from $HERE" >&2
  exit 1
fi
cd "$ROOT"
exec bash "$ROOT/deploy/preview/run_preview_stack.sh"
