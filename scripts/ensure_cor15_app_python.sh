#!/usr/bin/env bash
# COR-15: locate or create a PQ-capable *application* Python for stdlib ssl.
# Does not modify system Python. Does not touch production interpreters.
#
# Preference order:
#   1. COR15_APP_PYTHON (explicit)
#   2. Existing .venv-cor15-app (if ssl OpenSSL ≥ 3.5)
#   3. Homebrew python@3.14 / 3.13 / 3.12 linked to OpenSSL ≥ 3.5
# Then optionally create .venv-cor15-app and install requirements.txt.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VENV="${COR15_APP_VENV:-$ROOT/.venv-cor15-app}"
WANT_VENV="${COR15_ENSURE_VENV:-1}"
MIN_OPENSSL_HEX=0x30500000  # OpenSSL 3.5.0

die() { echo "ERROR: $*" >&2; exit 1; }
info() { echo "[cor15-app-python] $*" >&2; }

openssl_ok() {
  local py="$1"
  [ -x "$py" ] || return 1
  "$py" - <<'PY' 2>/dev/null
import ssl, sys
# OpenSSL 3.5.0 == 0x30500000
ok = getattr(ssl, "OPENSSL_VERSION_NUMBER", 0) >= 0x30500000
print(ssl.OPENSSL_VERSION)
sys.exit(0 if ok else 1)
PY
}

find_base_python() {
  if [ -n "${COR15_APP_PYTHON:-}" ]; then
    openssl_ok "$COR15_APP_PYTHON" >/dev/null || die \
      "COR15_APP_PYTHON=$COR15_APP_PYTHON lacks OpenSSL ≥3.5 in stdlib ssl"
    echo "$COR15_APP_PYTHON"
    return 0
  fi
  if [ -x "$VENV/bin/python" ] && openssl_ok "$VENV/bin/python" >/dev/null; then
    echo "$VENV/bin/python"
    return 0
  fi
  local cand ver
  for cand in \
    /opt/homebrew/bin/python3.14 \
    /opt/homebrew/opt/python@3.14/bin/python3.14 \
    /opt/homebrew/bin/python3.13 \
    /opt/homebrew/opt/python@3.13/bin/python3.13 \
    /opt/homebrew/bin/python3.12 \
    /opt/homebrew/opt/python@3.12/bin/python3.12 \
    /usr/local/opt/python@3.14/bin/python3.14 \
    /usr/local/opt/python@3.13/bin/python3.13 \
    /usr/local/opt/python@3.12/bin/python3.12
  do
    if ver="$(openssl_ok "$cand")"; then
      info "selected base interpreter $cand ($ver)"
      echo "$cand"
      return 0
    fi
  done
  return 1
}

BASE="$(find_base_python)" || die \
  "No Homebrew Python with stdlib ssl OpenSSL ≥3.5 found.
Install e.g. \`brew install python@3.14\` (links OpenSSL 3.5+) or set COR15_APP_PYTHON.
Do not upgrade/replace system /usr/bin/python3 for this.
Optional container: python:3.14-bookworm image rebuilt against OpenSSL ≥3.5."

if [ "$WANT_VENV" = "0" ]; then
  echo "$BASE"
  exit 0
fi

if [ ! -x "$VENV/bin/python" ] || ! openssl_ok "$VENV/bin/python" >/dev/null; then
  info "creating $VENV from $BASE"
  "$BASE" -m venv "$VENV"
fi

APP_PY="$VENV/bin/python"
openssl_ok "$APP_PY" >/dev/null || die "venv python lacks OpenSSL ≥3.5"

# Install app deps if missing (PQ crypto + FastAPI relay + server-side WS).
# `websockets` is required for uvicorn to accept /ws (websocket-client is client-only).
if ! "$APP_PY" -c "import cryptography, fastapi, uvicorn, websockets, websocket" 2>/dev/null; then
  info "installing requirements.txt into $VENV"
  "$APP_PY" -m pip install -q --upgrade pip
  "$APP_PY" -m pip install -q -r "$ROOT/requirements.txt"
fi

ver="$("$APP_PY" -c "import ssl; print(ssl.OPENSSL_VERSION)")"
info "app interpreter ready: $APP_PY ($ver)"
echo "$APP_PY"
