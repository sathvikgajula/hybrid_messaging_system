#!/usr/bin/env bash
# Sealed private preview: launch Alice & Bob demo accounts via the controlled PQ mailbox stack.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
exec bash "$ROOT/deploy/preview/run_preview_stack.sh" --alice-bob
