#!/usr/bin/env bash
# COR-15: reproducible local hybrid TLS staging harness (Caddy + OpenSSL ≥3.5).
# Reverse-proxies an isolated Sealed relay under SEALED_EDU_ROOT and exercises
# real HTTPS/WSS app paths via the COR-15 app Python interpreter.
#
# Profiles exercised:
#   hybrid-capable  — client/stack inventory (OpenSSL lists X25519MLKEM768)
#   hybrid-preferred — Caddy curves x25519mlkem768 x25519 (hybrid first; classical OK)
#   hybrid-required  — Caddy curves x25519mlkem768 only (classical KE rejected)
#
# Does not modify system Python/OpenSSL. Never disables certificate verification.
# Cleanup kills only harness-owned PIDs (never global `caddy stop`).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
STAGING="$ROOT/deploy/tls-staging"
GEN="$STAGING/.generated"
PORT="${COR15_TLS_PORT:-18443}"
RELAY_PORT="${COR15_RELAY_PORT:-18080}"
HOST="${COR15_TLS_HOST:-localhost}"
REPORT="$GEN/harness-report.json"
CADDY_PIDFILE="$GEN/caddy.pid"
RELAY_PIDFILE="$GEN/relay.pid"
LOGFILE="$GEN/caddy.log"
RELAY_LOG="$GEN/relay.log"

die() { echo "ERROR: $*" >&2; exit 1; }
info() { echo "[cor15] $*"; }

find_openssl35() {
  if [ -n "${OPENSSL_BIN:-}" ] && [ -x "${OPENSSL_BIN}" ]; then
    echo "$OPENSSL_BIN"
    return 0
  fi
  for cand in \
    /opt/homebrew/opt/openssl@3.6/bin/openssl \
    /opt/homebrew/opt/openssl@3.5/bin/openssl \
    /usr/local/opt/openssl@3.6/bin/openssl \
    /usr/local/opt/openssl@3.5/bin/openssl
  do
    if [ -x "$cand" ]; then
      echo "$cand"
      return 0
    fi
  done
  return 1
}

openssl_has_hybrid() {
  "$1" list -tls-groups 2>/dev/null | grep -qi 'X25519MLKEM768'
}

extract_group() {
  if command -v rg >/dev/null 2>&1; then
    rg -i 'Negotiated TLS1\.3 group:\s*(\S+)' -or '$1' "$1" 2>/dev/null | head -1 || true
  else
    sed -n 's/.*Negotiated TLS1\.3 group:[[:space:]]*\([^[:space:]]*\).*/\1/p' "$1" | head -1 || true
  fi
}

extract_verify() {
  if command -v rg >/dev/null 2>&1; then
    rg -i 'Verify return code:\s*([0-9]+)' -or '$1' "$1" 2>/dev/null | head -1 || true
  else
    sed -n 's/.*Verify return code:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$1" | head -1 || true
  fi
}

extract_cipher() {
  if command -v rg >/dev/null 2>&1; then
    rg -i 'Cipher\s*is\s+(\S+)' -or '$1' "$1" 2>/dev/null | head -1 || true
  else
    sed -n 's/.*Cipher[[:space:]]*is[[:space:]]*\([^[:space:]]*\).*/\1/p' "$1" | head -1 || true
  fi
}

extract_tls_version() {
  if command -v rg >/dev/null 2>&1; then
    rg -i 'Protocol\s*:\s*(\S+)' -or '$1' "$1" 2>/dev/null | head -1 || true
  else
    sed -n 's/.*Protocol[[:space:]]*:[[:space:]]*\([^[:space:]]*\).*/\1/p' "$1" | head -1 || true
  fi
}

extract_peer_temp_key() {
  # Classical X25519 often lacks "Negotiated TLS1.3 group"; Peer Temp Key still names it.
  if command -v rg >/dev/null 2>&1; then
    rg -i 'Peer Temp Key:\s*([^,]+)' -or '$1' "$1" 2>/dev/null | head -1 | tr -d ' ' || true
  else
    sed -n 's/.*Peer Temp Key:[[:space:]]*\([^,]*\).*/\1/p' "$1" | head -1 | tr -d ' ' || true
  fi
}

extract_handshake_bytes() {
  # Prints read_bytes|written_bytes from openssl s_client summary line.
  local line read_b write_b
  line="$(grep -i 'SSL handshake has read' "$1" 2>/dev/null | head -1 || true)"
  if [ -z "$line" ]; then
    echo "|"
    return 0
  fi
  read_b="$(printf '%s\n' "$line" | sed -n 's/.*read \([0-9][0-9]*\) bytes.*/\1/p')"
  write_b="$(printf '%s\n' "$line" | sed -n 's/.*written \([0-9][0-9]*\) bytes.*/\1/p')"
  echo "${read_b}|${write_b}"
}

kill_pidfile() {
  local pf="$1"
  if [ -f "$pf" ]; then
    local pid
    pid="$(cat "$pf" 2>/dev/null || true)"
    if [ -n "${pid:-}" ] && kill -0 "$pid" 2>/dev/null; then
      # Prefer process-group kill when the harness started a new session.
      kill -- "-$pid" 2>/dev/null || kill "$pid" 2>/dev/null || true
      local i=0
      while [ "$i" -lt 30 ] && kill -0 "$pid" 2>/dev/null; do
        sleep 0.1
        i=$((i + 1))
      done
      if kill -0 "$pid" 2>/dev/null; then
        kill -9 -- "-$pid" 2>/dev/null || kill -9 "$pid" 2>/dev/null || true
      fi
    fi
    rm -f "$pf"
  fi
}

# Also reap stray listeners only when they match harness pidfiles (scoped).
reap_port_listeners() {
  local port="$1"
  if ! command -v lsof >/dev/null 2>&1; then
    return 0
  fi
  local pids pid
  pids="$(lsof -nP -iTCP:"${port}" -sTCP:LISTEN -t 2>/dev/null || true)"
  [ -n "${pids:-}" ] || return 0
  for pid in $pids; do
    if [ -f "$CADDY_PIDFILE" ] && [ "$(cat "$CADDY_PIDFILE" 2>/dev/null)" = "$pid" ]; then
      info "Reaping leftover Caddy pid=$pid on port $port"
      kill "$pid" 2>/dev/null || true
    elif [ -f "$RELAY_PIDFILE" ] && [ "$(cat "$RELAY_PIDFILE" 2>/dev/null)" = "$pid" ]; then
      info "Reaping leftover relay pid=$pid on port $port"
      kill "$pid" 2>/dev/null || true
    fi
  done
}

cleanup() {
  # Scoped teardown only — never `caddy stop` (would hit unrelated instances).
  kill_pidfile "$CADDY_PIDFILE"
  kill_pidfile "$RELAY_PIDFILE"
}

trap cleanup EXIT

mkdir -p "$GEN"
chmod 700 "$GEN"

OPENSSL_BIN="$(find_openssl35)" || die \
  "OpenSSL ≥3.5 CLI not found (Homebrew openssl@3.5/3.6). Set OPENSSL_BIN or install via brew. System LibreSSL is insufficient."

OPENSSL_VER="$("$OPENSSL_BIN" version)"
openssl_has_hybrid "$OPENSSL_BIN" || die \
  "OpenSSL at $OPENSSL_BIN does not list X25519MLKEM768 ($OPENSSL_VER)"

command -v caddy >/dev/null 2>&1 || die \
  "caddy not found on PATH. Install Caddy ≥2.10 with Go hybrid TLS support."

CADDY_VER="$(caddy version 2>/dev/null | head -1)"
info "OpenSSL: $OPENSSL_BIN ($OPENSSL_VER)"
info "Caddy: $CADDY_VER"

# Application Python (stdlib ssl linked to OpenSSL ≥3.5) — not system Python.
ENSURE="$ROOT/scripts/ensure_cor15_app_python.sh"
chmod +x "$ENSURE" "$ROOT/scripts/cor15_relay_https_probe.py" 2>/dev/null || true
APP_PYTHON_RESOLVED=""
APP_PYTHON_ERR=""
if APP_PYTHON_RESOLVED="$("$ENSURE" 2>"$GEN/ensure-app-python.err")"; then
  APP_PYTHON="$APP_PYTHON_RESOLVED"
  APP_SSL_VER="$("$APP_PYTHON" -c "import ssl; print(ssl.OPENSSL_VERSION)")"
  info "App Python: $APP_PYTHON ($APP_SSL_VER)"
else
  APP_PYTHON=""
  APP_PYTHON_ERR="$(cat "$GEN/ensure-app-python.err" 2>/dev/null || true)"
  info "App Python unavailable (will record blocker): $APP_PYTHON_ERR"
fi

info "Generating local test CA + localhost leaf under $GEN"
cat > "$GEN/ca.ext" <<EOF
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
EOF

"$OPENSSL_BIN" req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout "$GEN/ca.key" -out "$GEN/ca.csr" -nodes \
  -subj "/CN=Sealed COR-15 Test CA" >/dev/null 2>&1

"$OPENSSL_BIN" x509 -req -in "$GEN/ca.csr" -signkey "$GEN/ca.key" \
  -out "$GEN/ca.crt" -days 3 -extfile "$GEN/ca.ext" >/dev/null 2>&1

"$OPENSSL_BIN" req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout "$GEN/server.key" -out "$GEN/server.csr" -nodes \
  -subj "/CN=${HOST}" >/dev/null 2>&1

cat > "$GEN/server.ext" <<EOF
subjectAltName=DNS:${HOST},DNS:localhost,IP:127.0.0.1
extendedKeyUsage=serverAuth
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF

"$OPENSSL_BIN" x509 -req -in "$GEN/server.csr" \
  -CA "$GEN/ca.crt" -CAkey "$GEN/ca.key" -CAcreateserial \
  -out "$GEN/server.crt" -days 3 -extfile "$GEN/server.ext" >/dev/null 2>&1

CERT_SIGALG="$("$OPENSSL_BIN" x509 -in "$GEN/server.crt" -noout -text 2>/dev/null \
  | awk -F': ' '/Signature Algorithm:/ {print $2; exit}')"
CA_SIGALG="$("$OPENSSL_BIN" x509 -in "$GEN/ca.crt" -noout -text 2>/dev/null \
  | awk -F': ' '/Signature Algorithm:/ {print $2; exit}')"
CERT_PUBKEY="$("$OPENSSL_BIN" x509 -in "$GEN/server.crt" -noout -text 2>/dev/null \
  | awk -F': ' '/Public Key Algorithm:/ {print $2; exit}')"

# Isolated educational storage — wipe prior synthetic accounts/DB/XFTP.
EDU_ROOT="$GEN/edu"
rm -rf "$EDU_ROOT"
mkdir -p "$EDU_ROOT"
chmod 700 "$EDU_ROOT"

write_caddyfile() {
  local curves_line="$1"
  cat > "$GEN/Caddyfile" <<EOF
{
	auto_https off
	admin off
}
https://${HOST}:${PORT} {
	bind 127.0.0.1
	tls server.crt server.key {
		curves ${curves_line}
	}
	reverse_proxy 127.0.0.1:${RELAY_PORT}
}
EOF
}

sclient_verify() {
  local out="$1"
  shift
  set +e
  "$OPENSSL_BIN" s_client -connect "127.0.0.1:${PORT}" -servername "$HOST" \
    -verify_hostname "$HOST" -verify_return_error \
    -CAfile "$GEN/ca.crt" -tls1_3 "$@" </dev/null \
    >"$out" 2>&1
  local rc=$?
  set -e
  echo "$rc"
}

sclient_timed() {
  # Prints: rc|elapsed_ms  and writes transcript to $1
  local out="$1"
  shift
  local start end elapsed rc
  start="$(python3 -c 'import time; print(time.perf_counter())')"
  set +e
  "$OPENSSL_BIN" s_client -connect "127.0.0.1:${PORT}" -servername "$HOST" \
    -verify_hostname "$HOST" -verify_return_error \
    -CAfile "$GEN/ca.crt" -tls1_3 "$@" </dev/null \
    >"$out" 2>&1
  rc=$?
  set -e
  end="$(python3 -c 'import time; print(time.perf_counter())')"
  elapsed="$(python3 -c "print(round(($end - $start) * 1000, 3))")"
  echo "${rc}|${elapsed}"
}

start_caddy() {
  kill_pidfile "$CADDY_PIDFILE"
  (
    cd "$GEN"
    # New session so cleanup can signal the process group without touching others.
    if command -v setsid >/dev/null 2>&1; then
      setsid caddy run --config ./Caddyfile --adapter caddyfile >"$LOGFILE" 2>&1 &
    else
      caddy run --config ./Caddyfile --adapter caddyfile >"$LOGFILE" 2>&1 &
    fi
    echo $! >"$CADDY_PIDFILE"
  )
}

wait_caddy_ready() {
  local ready=0 i=0 rc
  while [ "$i" -lt 50 ]; do
    rc="$(sclient_verify "$GEN/sclient-ready.txt" -groups X25519MLKEM768)"
    if [ "$rc" = "0" ]; then
      ready=1
      break
    fi
    # During preferred mode, default also works; during required, hybrid group required.
    rc="$(sclient_verify "$GEN/sclient-ready.txt")"
    if [ "$rc" = "0" ]; then
      ready=1
      break
    fi
    i=$((i + 1))
    sleep 0.1
  done
  [ "$ready" = 1 ] || die "Caddy did not become ready with verified TLS; see $LOGFILE and $GEN/sclient-ready.txt"
}

export HOME="$GEN"
export XDG_DATA_HOME="$GEN/xdg-data"
export XDG_CONFIG_HOME="$GEN/xdg-config"
mkdir -p "$XDG_DATA_HOME" "$XDG_CONFIG_HOME"

cleanup
reap_port_listeners "$PORT"
reap_port_listeners "$RELAY_PORT"

info "Starting isolated Sealed relay on 127.0.0.1:${RELAY_PORT} (SEALED_EDU_ROOT)"
RELAY_PY="${APP_PYTHON:-}"
if [ -z "$RELAY_PY" ]; then
  for cand in \
    "$ROOT/.venv-cor15-app/bin/python" \
    "$ROOT/../hybrid_messaging_system/.venv-pqc/bin/python" \
    "$ROOT/.venv-pqc/bin/python" \
    "$(command -v python3)"
  do
    if [ -n "$cand" ] && [ -x "$cand" ]; then
      RELAY_PY="$cand"
      break
    fi
  done
fi
[ -n "$RELAY_PY" ] || die "No Python available to start the staging relay"

(
  cd "$ROOT"
  export SEALED_EDUCATIONAL_RELAY=1
  export SEALED_EDU_ROOT="$EDU_ROOT"
  export SEALED_BIND=127.0.0.1
  export SEALED_PORT="$RELAY_PORT"
  unset SEALED_ALLOW_CLASSICAL_MESSAGING || true
  unset SEALED_ALLOW_CLASSICAL_REGISTER || true
  unset SEALED_ALLOW_CLASSICAL_SIGNUP || true
  unset SEALED_TESTING || true
  if command -v setsid >/dev/null 2>&1; then
    setsid "$RELAY_PY" -c "import server; server.run_relay()" >"$RELAY_LOG" 2>&1 &
  else
    "$RELAY_PY" -c "import server; server.run_relay()" >"$RELAY_LOG" 2>&1 &
  fi
  echo $! >"$RELAY_PIDFILE"
)

relay_ready=0
i=0
while [ "$i" -lt 80 ]; do
  if command -v curl >/dev/null 2>&1; then
    if curl -sf "http://127.0.0.1:${RELAY_PORT}/" >/dev/null 2>&1; then
      relay_ready=1
      break
    fi
  else
    if "$RELAY_PY" -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:${RELAY_PORT}/', timeout=1)" 2>/dev/null; then
      relay_ready=1
      break
    fi
  fi
  i=$((i + 1))
  sleep 0.1
done
[ "$relay_ready" = 1 ] || die "Relay did not become ready; see $RELAY_LOG"

# --- Profile: hybrid-preferred (default staging) ---
write_caddyfile "x25519mlkem768 x25519"
info "Starting Caddy (hybrid-preferred: x25519mlkem768 x25519) on https://127.0.0.1:${PORT}"
start_caddy
wait_caddy_ready

info "Probing forced hybrid group X25519MLKEM768 (preferred profile)"
HYBRID_TIMED="$(sclient_timed "$GEN/sclient-hybrid.txt" -groups X25519MLKEM768)"
HYBRID_RC="${HYBRID_TIMED%%|*}"
HYBRID_MS="${HYBRID_TIMED##*|}"
HYBRID_GROUP="$(extract_group "$GEN/sclient-hybrid.txt")"
HYBRID_VERIFY="$(extract_verify "$GEN/sclient-hybrid.txt")"
HYBRID_CIPHER="$(extract_cipher "$GEN/sclient-hybrid.txt")"
HYBRID_PROTO="$(extract_tls_version "$GEN/sclient-hybrid.txt")"

info "Probing default OpenSSL ≥3.5 group preference (preferred profile)"
DEFAULT_TIMED="$(sclient_timed "$GEN/sclient-default.txt")"
DEFAULT_RC="${DEFAULT_TIMED%%|*}"
DEFAULT_MS="${DEFAULT_TIMED##*|}"
DEFAULT_GROUP="$(extract_group "$GEN/sclient-default.txt")"
DEFAULT_VERIFY="$(extract_verify "$GEN/sclient-default.txt")"

info "Probing classical X25519 control against preferred profile (allowed fallback)"
CLASSICAL_TIMED="$(sclient_timed "$GEN/sclient-classical-preferred.txt" -groups X25519)"
CLASSICAL_RC="${CLASSICAL_TIMED%%|*}"
CLASSICAL_MS="${CLASSICAL_TIMED##*|}"
CLASSICAL_GROUP="$(extract_group "$GEN/sclient-classical-preferred.txt")"
if [ -z "${CLASSICAL_GROUP:-}" ]; then
  CLASSICAL_GROUP="$(extract_peer_temp_key "$GEN/sclient-classical-preferred.txt")"
fi
CLASSICAL_VERIFY="$(extract_verify "$GEN/sclient-classical-preferred.txt")"
HYBRID_HS_BYTES="$(extract_handshake_bytes "$GEN/sclient-hybrid.txt")"
HYBRID_HS_READ="${HYBRID_HS_BYTES%%|*}"
HYBRID_HS_WRITE="${HYBRID_HS_BYTES##*|}"
CLASSICAL_HS_BYTES="$(extract_handshake_bytes "$GEN/sclient-classical-preferred.txt")"
CLASSICAL_HS_READ="${CLASSICAL_HS_BYTES%%|*}"
CLASSICAL_HS_WRITE="${CLASSICAL_HS_BYTES##*|}"

HYBRID_OK=0
if [ "$HYBRID_RC" = "0" ] && [ "${HYBRID_VERIFY:-}" = "0" ] && [ "${HYBRID_GROUP:-}" = "X25519MLKEM768" ]; then
  HYBRID_OK=1
fi

PREFERRED_CLASSICAL_OK=0
if [ "$CLASSICAL_RC" = "0" ] && [ "${CLASSICAL_VERIFY:-}" = "0" ]; then
  case "${CLASSICAL_GROUP:-}" in
    X25519|x25519) PREFERRED_CLASSICAL_OK=1 ;;
  esac
fi

CURL_BODY=""
CURL_HTTP=""
CURL_RC=1
if command -v curl >/dev/null 2>&1; then
  set +e
  CURL_HTTP="$(curl --cacert "$GEN/ca.crt" \
    --resolve "${HOST}:${PORT}:127.0.0.1" \
    "https://${HOST}:${PORT}/" -sS -o "$GEN/http-body.txt" -w '%{http_code}' 2>"$GEN/curl.err")"
  CURL_RC=$?
  set -e
  if [ "$CURL_RC" -eq 0 ]; then
    CURL_BODY="$(cat "$GEN/http-body.txt" 2>/dev/null || true)"
  fi
fi

OPENSSL_CONF_APP="$GEN/openssl-app-hybrid.cnf"
cat > "$OPENSSL_CONF_APP" <<EOF
openssl_conf = openssl_init

[openssl_init]
ssl_conf = ssl_sect

[ssl_sect]
system_default = system_default_sect

[system_default_sect]
Groups = X25519MLKEM768
EOF

OPENSSL_CONF_CLASSICAL="$GEN/openssl-app-classical.cnf"
cat > "$OPENSSL_CONF_CLASSICAL" <<EOF
openssl_conf = openssl_init

[openssl_init]
ssl_conf = ssl_sect

[ssl_sect]
system_default = system_default_sect

[system_default_sect]
Groups = X25519
EOF

APP_PROBE_JSON="$GEN/app-https-probe.json"
APP_PROBE_RC=2
APP_HYBRID_VERIFIED=0
if [ -n "${APP_PYTHON:-}" ]; then
  info "App HTTPS/WSS paths via $APP_PYTHON (hybrid-only OPENSSL_CONF Groups)"
  export COR15_HOST="$HOST"
  export COR15_PORT="$PORT"
  export COR15_CA="$GEN/ca.crt"
  export COR15_APP_PROBE_OUT="$APP_PROBE_JSON"
  export COR15_FORCE_HYBRID_GROUPS=1
  export OPENSSL_CONF="$OPENSSL_CONF_APP"
  set +e
  "$APP_PYTHON" "$ROOT/scripts/cor15_relay_https_probe.py" >"$GEN/app-https-probe.stdout" 2>"$GEN/app-https-probe.stderr"
  APP_PROBE_RC=$?
  set -e
  unset OPENSSL_CONF
  unset COR15_FORCE_HYBRID_GROUPS
  if [ "$APP_PROBE_RC" -eq 0 ] && [ -f "$APP_PROBE_JSON" ]; then
    if grep -q '"application_hybrid_verified": true' "$APP_PROBE_JSON"; then
      APP_HYBRID_VERIFIED=1
    fi
  fi
else
  echo '{"ok": false, "error": "no app python"}' >"$APP_PROBE_JSON"
fi

# --- Profile: hybrid-required (no classical KE fallback) ---
info "Reconfiguring Caddy to hybrid-required (curves x25519mlkem768 only)"
write_caddyfile "x25519mlkem768"
start_caddy
wait_caddy_ready

info "hybrid-required: hybrid client must succeed"
REQ_HYBRID_TIMED="$(sclient_timed "$GEN/sclient-required-hybrid.txt" -groups X25519MLKEM768)"
REQ_HYBRID_RC="${REQ_HYBRID_TIMED%%|*}"
REQ_HYBRID_MS="${REQ_HYBRID_TIMED##*|}"
REQ_HYBRID_GROUP="$(extract_group "$GEN/sclient-required-hybrid.txt")"
REQ_HYBRID_VERIFY="$(extract_verify "$GEN/sclient-required-hybrid.txt")"

info "hybrid-required: classical X25519-only client must fail (no silent downgrade)"
REQ_CLASSICAL_TIMED="$(sclient_timed "$GEN/sclient-required-classical.txt" -groups X25519)"
REQ_CLASSICAL_RC="${REQ_CLASSICAL_TIMED%%|*}"
REQ_CLASSICAL_MS="${REQ_CLASSICAL_TIMED##*|}"
REQ_CLASSICAL_GROUP="$(extract_group "$GEN/sclient-required-classical.txt")"

REQUIRED_HYBRID_OK=0
if [ "$REQ_HYBRID_RC" = "0" ] && [ "${REQ_HYBRID_VERIFY:-}" = "0" ] && [ "${REQ_HYBRID_GROUP:-}" = "X25519MLKEM768" ]; then
  REQUIRED_HYBRID_OK=1
fi

REQUIRED_REJECTS_CLASSICAL=0
if [ "$REQ_CLASSICAL_RC" != "0" ]; then
  REQUIRED_REJECTS_CLASSICAL=1
fi

# App-level classical-only client against hybrid-required (expect handshake failure).
APP_REQUIRED_CLASSICAL_REJECT=0
if [ -n "${APP_PYTHON:-}" ]; then
  info "App classical-only Groups=X25519 against hybrid-required (expect fail)"
  set +e
  (
    export OPENSSL_CONF="$OPENSSL_CONF_CLASSICAL"
    export COR15_FORCE_HYBRID_GROUPS=0
    "$APP_PYTHON" - <<'PY'
import os, socket, ssl, sys
host = os.environ["COR15_HOST"]
port = int(os.environ["COR15_PORT"])
ca = os.environ["COR15_CA"]
ctx = ssl.create_default_context(cafile=ca)
assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
try:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as ssock:
            print("UNEXPECTED_SUCCESS", ssock.version(), ssock.cipher())
            sys.exit(1)
except ssl.SSLError as e:
    print("REJECTED_AS_EXPECTED", type(e).__name__, str(e)[:200])
    sys.exit(0)
except OSError as e:
    # Connection reset / syscall errors also count as rejection.
    print("REJECTED_AS_EXPECTED", type(e).__name__, str(e)[:200])
    sys.exit(0)
PY
  ) >"$GEN/app-required-classical.stdout" 2>"$GEN/app-required-classical.stderr"
  APP_REQ_RC=$?
  set -e
  if [ "$APP_REQ_RC" -eq 0 ]; then
    APP_REQUIRED_CLASSICAL_REJECT=1
  fi
fi

# Restore preferred profile for any follow-up (leave staging in preferred state).
info "Restoring Caddy hybrid-preferred curves for leftover staging state"
write_caddyfile "x25519mlkem768 x25519"
start_caddy
wait_caddy_ready

# Report writer
if [ -z "${PYTHON_BIN:-}" ]; then
  for cand in \
    "${APP_PYTHON:-}" \
    "$ROOT/.venv-cor15-app/bin/python" \
    "$ROOT/.venv-pqc/bin/python" \
    "$ROOT/../hybrid_messaging_system/.venv-pqc/bin/python" \
    "$(command -v python3)"
  do
    if [ -n "$cand" ] && [ -x "$cand" ]; then
      PYTHON_BIN="$cand"
      break
    fi
  done
fi

export COR15_HOST="$HOST"
export COR15_PORT="$PORT"
export COR15_CA="$GEN/ca.crt"
export COR15_GEN="$GEN"
export COR15_ROOT="$ROOT"
export COR15_OPENSSL_BIN="$OPENSSL_BIN"
export COR15_OPENSSL_VER="$OPENSSL_VER"
export COR15_CADDY_VER="$CADDY_VER"
export COR15_HYBRID_RC="$HYBRID_RC"
export COR15_HYBRID_GROUP="${HYBRID_GROUP:-}"
export COR15_HYBRID_VERIFY="${HYBRID_VERIFY:-}"
export COR15_HYBRID_MS="${HYBRID_MS:-}"
export COR15_HYBRID_CIPHER="${HYBRID_CIPHER:-}"
export COR15_HYBRID_PROTO="${HYBRID_PROTO:-}"
export COR15_DEFAULT_RC="$DEFAULT_RC"
export COR15_DEFAULT_GROUP="${DEFAULT_GROUP:-}"
export COR15_DEFAULT_VERIFY="${DEFAULT_VERIFY:-}"
export COR15_DEFAULT_MS="${DEFAULT_MS:-}"
export COR15_CLASSICAL_RC="$CLASSICAL_RC"
export COR15_CLASSICAL_GROUP="${CLASSICAL_GROUP:-}"
export COR15_CLASSICAL_VERIFY="${CLASSICAL_VERIFY:-}"
export COR15_CLASSICAL_MS="${CLASSICAL_MS:-}"
export COR15_PREFERRED_CLASSICAL_OK="$PREFERRED_CLASSICAL_OK"
export COR15_HYBRID_HS_READ="${HYBRID_HS_READ:-}"
export COR15_HYBRID_HS_WRITE="${HYBRID_HS_WRITE:-}"
export COR15_CLASSICAL_HS_READ="${CLASSICAL_HS_READ:-}"
export COR15_CLASSICAL_HS_WRITE="${CLASSICAL_HS_WRITE:-}"
export COR15_CURL_HTTP="${CURL_HTTP:-}"
export COR15_CURL_BODY="${CURL_BODY:-}"
export COR15_HYBRID_OK="$HYBRID_OK"
export COR15_APP_PYTHON="${APP_PYTHON:-}"
export COR15_APP_PROBE_RC="$APP_PROBE_RC"
export COR15_APP_HYBRID_VERIFIED="$APP_HYBRID_VERIFIED"
export COR15_APP_PYTHON_ERR="${APP_PYTHON_ERR:-}"
export COR15_RELAY_PORT="$RELAY_PORT"
export COR15_RELAY_PY="$RELAY_PY"
export COR15_EDU_ROOT="$EDU_ROOT"
export COR15_CERT_SIGALG="${CERT_SIGALG:-}"
export COR15_CA_SIGALG="${CA_SIGALG:-}"
export COR15_CERT_PUBKEY="${CERT_PUBKEY:-}"
export COR15_REQ_HYBRID_RC="$REQ_HYBRID_RC"
export COR15_REQ_HYBRID_GROUP="${REQ_HYBRID_GROUP:-}"
export COR15_REQ_HYBRID_VERIFY="${REQ_HYBRID_VERIFY:-}"
export COR15_REQ_HYBRID_MS="${REQ_HYBRID_MS:-}"
export COR15_REQ_CLASSICAL_RC="$REQ_CLASSICAL_RC"
export COR15_REQ_CLASSICAL_GROUP="${REQ_CLASSICAL_GROUP:-}"
export COR15_REQUIRED_HYBRID_OK="$REQUIRED_HYBRID_OK"
export COR15_REQUIRED_REJECTS_CLASSICAL="$REQUIRED_REJECTS_CLASSICAL"
export COR15_APP_REQUIRED_CLASSICAL_REJECT="$APP_REQUIRED_CLASSICAL_REJECT"

set +e
"$PYTHON_BIN" - <<'PY'
import json, os, platform, shutil, ssl, socket, sys
from pathlib import Path

host = os.environ["COR15_HOST"]
port = int(os.environ["COR15_PORT"])
ca = os.environ["COR15_CA"]
gen = Path(os.environ["COR15_GEN"])

app_probe = {}
app_probe_path = gen / "app-https-probe.json"
if app_probe_path.exists():
    try:
        app_probe = json.loads(app_probe_path.read_text())
    except json.JSONDecodeError:
        app_probe = {"error": "invalid app-https-probe.json"}

py_probe = {
    "python": sys.version.split()[0],
    "executable": sys.executable,
    "ssl_openssl_version": ssl.OPENSSL_VERSION,
    "ssl_openssl_version_number": getattr(ssl, "OPENSSL_VERSION_NUMBER", None),
    "verify_mode": "CERT_REQUIRED",
    "check_hostname": True,
    "negotiated_group": None,
    "tls_version": None,
    "connected": False,
    "error": None,
    "application_hybrid_verified": False,
    "role": "inventory_interpreter",
    "note": (
        "Inventory interpreter only; app TLS evidence is app_https_probe / "
        "COR15_APP_PYTHON."
    ),
}
try:
    ctx = ssl.create_default_context(cafile=ca)
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            py_probe["connected"] = True
            py_probe["tls_version"] = ssock.version()
            cipher = ssock.cipher()
            py_probe["cipher"] = list(cipher) if cipher else None
except Exception as e:  # noqa: BLE001
    py_probe["error"] = f"{type(e).__name__}: {e}"

(gen / "python-ssl-probe.json").write_text(json.dumps(py_probe, indent=2) + "\n")

def _int_or_none(s: str):
    return int(s) if s and s.isdigit() else None

def _float_or_none(s: str):
    try:
        return float(s) if s else None
    except ValueError:
        return None

hybrid_ok = os.environ.get("COR15_HYBRID_OK") == "1"
app_hybrid = os.environ.get("COR15_APP_HYBRID_VERIFIED") == "1"
app_py = os.environ.get("COR15_APP_PYTHON") or None
required_hybrid_ok = os.environ.get("COR15_REQUIRED_HYBRID_OK") == "1"
required_rejects = os.environ.get("COR15_REQUIRED_REJECTS_CLASSICAL") == "1"
app_req_reject = os.environ.get("COR15_APP_REQUIRED_CLASSICAL_REJECT") == "1"
preferred_classical_ok = os.environ.get("COR15_PREFERRED_CLASSICAL_OK") == "1"

paths = app_probe.get("paths") or {}
path_checks = {
    "register": "register_alice" in paths and (paths.get("register_alice") or {}).get("status") == 200,
    "keys_lookup": (paths.get("keys_lookup") or {}).get("status") == 200,
    "send": (paths.get("send") or {}).get("status") == 200,
    "inbox": (paths.get("inbox") or {}).get("status") == 200,
    "ack": (paths.get("ack") or {}).get("ok") is True,
    "ws_live_delivery": (paths.get("ws_live_delivery") or {}).get("received") is True,
    "ws_reconnect": (paths.get("ws_reconnect") or {}).get("auth_type") == "ok",
    "xftp_upload": (paths.get("xftp_create_upload") or {}).get("put_ok") is True,
    "xftp_download": (paths.get("xftp_download") or {}).get("matches") is True,
}

report = {
    "cor": "COR-15",
    "issue": 48,
    "host": platform.node(),
    "platform": platform.platform(),
    "profiles": {
        "hybrid_capable": {
            "definition": "Client/stack lists X25519MLKEM768 (OpenSSL ≥3.5 / COR-15 app interpreter)",
            "openssl_lists_x25519mlkem768": True,
            "app_interpreter_openssl_ge_3_5": bool(app_py),
        },
        "hybrid_preferred": {
            "definition": "Caddy curves x25519mlkem768 x25519 — prefer hybrid, allow classical",
            "hybrid_negotiation_verified": hybrid_ok,
            "classical_x25519_still_accepted": preferred_classical_ok,
            "negotiated_hybrid_group": os.environ.get("COR15_HYBRID_GROUP") or None,
            "negotiated_classical_group": os.environ.get("COR15_CLASSICAL_GROUP") or None,
        },
        "hybrid_required": {
            "definition": "Caddy curves x25519mlkem768 only — reject incompatible peers",
            "hybrid_negotiation_verified": required_hybrid_ok,
            "classical_x25519_rejected": required_rejects,
            "app_classical_groups_rejected": app_req_reject,
            "silent_downgrade": False if (required_hybrid_ok and required_rejects) else None,
        },
    },
    "caddy": {
        "path": shutil.which("caddy"),
        "version": os.environ.get("COR15_CADDY_VER"),
        "listen": f"https://127.0.0.1:{port}",
        "server_name": host,
        "bind": "127.0.0.1",
        "curves_preferred": ["x25519mlkem768", "x25519"],
        "curves_required": ["x25519mlkem768"],
        "upstream": f"127.0.0.1:{os.environ.get('COR15_RELAY_PORT')}",
        "cleanup": "PID/process-group scoped kill only (no global caddy stop)",
    },
    "relay": {
        "python": os.environ.get("COR15_RELAY_PY"),
        "bind": "127.0.0.1",
        "port": int(os.environ.get("COR15_RELAY_PORT", "0")),
        "sealed_edu_root": os.environ.get("COR15_EDU_ROOT"),
        "educational_relay": True,
        "classical_messaging": False,
        "edu_root_wiped_each_run": True,
    },
    "transport_report": {
        "tls_version": os.environ.get("COR15_HYBRID_PROTO") or None,
        "group": os.environ.get("COR15_HYBRID_GROUP") or None,
        "cipher": os.environ.get("COR15_HYBRID_CIPHER") or None,
        "cert_signature_algorithm": os.environ.get("COR15_CERT_SIGALG") or None,
        "ca_signature_algorithm": os.environ.get("COR15_CA_SIGALG") or None,
        "cert_public_key_algorithm": os.environ.get("COR15_CERT_PUBKEY") or None,
        "chain_hostname_verify": {
            "verify_hostname": host,
            "verify_return_error": True,
            "verify_return_code": _int_or_none(os.environ.get("COR15_HYBRID_VERIFY") or ""),
            "s_client_exit_0": hybrid_ok,
        },
        "classical_cert_assumptions": app_probe.get("classical_cert_assumptions")
        or {
            "leaf": "ECDSA P-256 staging leaf",
            "ca": "ECDSA P-256 staging CA",
            "pq_certificates": False,
        },
        "app_layer_mldsa_auth": app_probe.get("app_layer_mldsa_auth"),
    },
    "measurements": {
        "openssl_s_client_handshake_ms": {
            "hybrid_x25519mlkem768_preferred": _float_or_none(os.environ.get("COR15_HYBRID_MS") or ""),
            "default_preference": _float_or_none(os.environ.get("COR15_DEFAULT_MS") or ""),
            "classical_x25519_preferred": _float_or_none(os.environ.get("COR15_CLASSICAL_MS") or ""),
            "hybrid_x25519mlkem768_required": _float_or_none(os.environ.get("COR15_REQ_HYBRID_MS") or ""),
        },
        "openssl_s_client_handshake_bytes": {
            "hybrid_read": _int_or_none(os.environ.get("COR15_HYBRID_HS_READ") or ""),
            "hybrid_written": _int_or_none(os.environ.get("COR15_HYBRID_HS_WRITE") or ""),
            "classical_x25519_read": _int_or_none(os.environ.get("COR15_CLASSICAL_HS_READ") or ""),
            "classical_x25519_written": _int_or_none(os.environ.get("COR15_CLASSICAL_HS_WRITE") or ""),
            "note": "From openssl 'SSL handshake has read/written' lines (preferred profile).",
        },
        "note": (
            "Wall-clock s_client process time includes process startup. "
            "App-path handshake_total_ms is in app_https_probe.tls_observations; "
            "CPython ssl I/O bypasses Python socket wrappers so app wire-byte "
            "counts are not authoritative — use openssl handshake bytes above."
        ),
        "app_tls_observations": app_probe.get("tls_observations"),
        "wss_establish_ms": (paths.get("ws_connect") or {}).get("wss_establish_ms"),
        "wss_reconnect_ms": (paths.get("ws_reconnect") or {}).get("establish_ms"),
    },
    "openssl_client": {
        "path": os.environ.get("COR15_OPENSSL_BIN"),
        "version": os.environ.get("COR15_OPENSSL_VER"),
        "verify_hostname": host,
        "verify_return_error": True,
        "forced_groups_probe": {
            "groups": "X25519MLKEM768",
            "exit_code": int(os.environ.get("COR15_HYBRID_RC", "1")),
            "negotiated_group": os.environ.get("COR15_HYBRID_GROUP") or None,
            "verify_return_code": _int_or_none(os.environ.get("COR15_HYBRID_VERIFY") or ""),
            "hybrid_negotiation_verified": hybrid_ok,
            "handshake_ms": _float_or_none(os.environ.get("COR15_HYBRID_MS") or ""),
            "requires_successful_exit": True,
        },
        "default_preference_probe": {
            "exit_code": int(os.environ.get("COR15_DEFAULT_RC", "1")),
            "negotiated_group": os.environ.get("COR15_DEFAULT_GROUP") or None,
            "verify_return_code": _int_or_none(os.environ.get("COR15_DEFAULT_VERIFY") or ""),
            "handshake_ms": _float_or_none(os.environ.get("COR15_DEFAULT_MS") or ""),
        },
        "classical_control_preferred": {
            "groups": "X25519",
            "exit_code": int(os.environ.get("COR15_CLASSICAL_RC", "1")),
            "negotiated_group": os.environ.get("COR15_CLASSICAL_GROUP") or None,
            "verify_return_code": _int_or_none(os.environ.get("COR15_CLASSICAL_VERIFY") or ""),
            "handshake_ms": _float_or_none(os.environ.get("COR15_CLASSICAL_MS") or ""),
            "accepted_under_preferred": preferred_classical_ok,
        },
        "hybrid_required_probe": {
            "hybrid_exit_code": int(os.environ.get("COR15_REQ_HYBRID_RC", "1")),
            "hybrid_group": os.environ.get("COR15_REQ_HYBRID_GROUP") or None,
            "hybrid_verify_return_code": _int_or_none(os.environ.get("COR15_REQ_HYBRID_VERIFY") or ""),
            "classical_exit_code": int(os.environ.get("COR15_REQ_CLASSICAL_RC", "0")),
            "classical_group": os.environ.get("COR15_REQ_CLASSICAL_GROUP") or None,
            "hybrid_ok": required_hybrid_ok,
            "classical_rejected": required_rejects,
        },
    },
    "http_fetch_curl": {
        "http_code": os.environ.get("COR15_CURL_HTTP") or None,
        "body_preview": (os.environ.get("COR15_CURL_BODY") or "")[:200] or None,
        "note": "macOS curl often uses Secure Transport; success does not prove hybrid KE.",
    },
    "app_python": {
        "executable": app_py,
        "ensure_error": os.environ.get("COR15_APP_PYTHON_ERR") or None,
        "https_probe_exit_code": int(os.environ.get("COR15_APP_PROBE_RC", "2")),
        "https_probe": app_probe,
        "application_hybrid_verified": app_hybrid,
        "app_paths_ok": path_checks,
        "hybrid_evidence_method": (
            "OPENSSL_CONF system_default Groups=X25519MLKEM768 + successful "
            "CERT_REQUIRED handshakes on register/keys/send/inbox/ack/xftp/wss"
            if app_hybrid
            else None
        ),
        "hybrid_required_rejects_classical_app": app_req_reject,
    },
    "python_ssl_probe": py_probe,
    "docker_present": bool(shutil.which("docker")),
    "system_openssl_untouched": True,
    "system_python_untouched": True,
    "certificate_verification": "required (local test CA; verify_hostname + verify_return_error)",
    "verify_false_used": False,
    "application_client_hybrid_verified": app_hybrid,
    "staging_hybrid_server_client_verified": hybrid_ok,
    "app_https_register_send_ok": bool(app_probe.get("ok")),
    "blockers": [],
}
if not hybrid_ok:
    report["blockers"].append(
        "OpenSSL s_client did not negotiate X25519MLKEM768 with successful "
        "exit, verify_return_error, and verify return code 0"
    )
if not app_py:
    report["blockers"].append(
        "No PQ-capable application Python (stdlib ssl OpenSSL ≥3.5). "
        + (os.environ.get("COR15_APP_PYTHON_ERR") or "Run scripts/ensure_cor15_app_python.sh")
    )
elif not app_probe.get("ok"):
    report["blockers"].append(
        "App HTTPS/WSS path probe failed: "
        + str(app_probe.get("error") or f"exit {os.environ.get('COR15_APP_PROBE_RC')}")
    )
elif not app_hybrid:
    report["blockers"].append(
        "App path succeeded but hybrid negotiation was not evidenced "
        f"(ssl={app_probe.get('ssl_openssl_version')})"
    )
if not required_hybrid_ok:
    report["blockers"].append("hybrid-required profile failed to negotiate X25519MLKEM768")
if not required_rejects:
    report["blockers"].append(
        "hybrid-required profile did not reject classical X25519-only peer "
        "(silent downgrade risk)"
    )
if app_py and not app_req_reject:
    report["blockers"].append(
        "App classical-only Groups=X25519 was not rejected under hybrid-required"
    )
if not report["docker_present"]:
    report["blockers"].append(
        "Docker unavailable on this host (optional; host Caddy used instead)"
    )
# Production / default-runtime blockers (not staging failures)
report["remaining_gaps"] = [
    "Default GUI/CLI stock python.org OpenSSL 3.0.x cannot negotiate hybrid",
    "Production deploy/Caddyfile unchanged (no live ingress promotion)",
    "Staging certificates remain classical ECDSA (hybrid KE ≠ PQ certs)",
]
if not report["docker_present"]:
    report["remaining_gaps"].append("Docker packaging not exercised on this host")

out = gen / "harness-report.json"
out.write_text(json.dumps(report, indent=2) + "\n")
print(json.dumps(report, indent=2))
sys.exit(0 if hybrid_ok else 2)
PY
PY_RC=$?

echo
if [ "$PY_RC" -eq 0 ]; then
  info "VERIFIED: staging Caddy ↔ OpenSSL≥3.5 negotiated X25519MLKEM768 (verify_hostname + verify_return_error, exit 0)."
  if [ "$APP_HYBRID_VERIFIED" = "1" ]; then
    info "VERIFIED: app interpreter HTTPS/WSS paths negotiated hybrid (OPENSSL_CONF Groups=X25519MLKEM768)."
  else
    info "NOT verified / incomplete: application hybrid negotiation — see blockers in $REPORT"
  fi
  if [ "$REQUIRED_REJECTS_CLASSICAL" = "1" ] && [ "$REQUIRED_HYBRID_OK" = "1" ]; then
    info "VERIFIED: hybrid-required rejects classical X25519-only peers (no silent downgrade)."
  else
    info "NOT verified: hybrid-required rejection — see blockers in $REPORT"
  fi
  info "Report: $REPORT"
  exit 0
fi

info "BLOCKED/FAILED: hybrid negotiation not evidenced. See $REPORT and $GEN/sclient-hybrid.txt"
exit 2
