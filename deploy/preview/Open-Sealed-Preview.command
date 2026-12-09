#!/bin/bash
# Double-clickable Sealed V3 private preview launcher (macOS).
cd "$(dirname "$0")/../.."
exec bash deploy/preview/run_preview_stack.sh
