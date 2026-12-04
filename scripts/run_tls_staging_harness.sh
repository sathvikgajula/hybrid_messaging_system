#!/usr/bin/env bash
# COR-15: reproducible local hybrid TLS staging harness (Caddy + OpenSSL ≥3.5).
# Reverse-proxies an isolated Sealed relay under SEALED_EDU_ROOT and exercises
# HTTPS registration + authenticated /send via the app Python interpreter.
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

kill_pidfile() {
  local pf="$1"
  if [ -f "$pf" ]; then
    local pid
    pid="$(cat "$pf" 2>/dev/null || true)"
    if [ -n "${pid:-}" ] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      # Wait briefly; do not use `caddy stop` (global / shared admin).
      local i=0
      while [ "$i" -lt 30 ] && kill -0 "$pid" 2>/dev/null; do
        sleep 0.1
        i=$((i + 1))
      done
      if kill -0 "$pid" 2>/dev/null; then
        kill -9 "$pid" 2>/dev/null || true
      fi
    fi
    rm -f "$pf"
  fi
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
# OpenSSL 3.5+/Python 3.14 require CA keyUsage on the trust anchor.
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

# Isolated educational storage for the staging relay (synthetic DB/XFTP).
EDU_ROOT="$GEN/edu"
mkdir -p "$EDU_ROOT"
chmod 700 "$EDU_ROOT"

# Relative paths avoid Caddyfile breakage when the repo path contains spaces.
# Explicit loopback bind — do not advertise on all interfaces.
cat > "$GEN/Caddyfile" <<EOF
{
	auto_https off
	admin off
}
https://${HOST}:${PORT} {
	bind 127.0.0.1
	tls server.crt server.key {
		curves x25519mlkem768 x25519
	}
	reverse_proxy 127.0.0.1:${RELAY_PORT}
}
EOF

export HOME="$GEN"
export XDG_DATA_HOME="$GEN/xdg-data"
export XDG_CONFIG_HOME="$GEN/xdg-config"
mkdir -p "$XDG_DATA_HOME" "$XDG_CONFIG_HOME"

cleanup
info "Starting isolated Sealed relay on 127.0.0.1:${RELAY_PORT} (SEALED_EDU_ROOT)"
RELAY_PY="${APP_PYTHON:-}"
if [ -z "$RELAY_PY" ]; then
  # Fallback for relay process only (crypto via .venv-pqc if present).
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
  "$RELAY_PY" -c "import server; server.run_relay()" >"$RELAY_LOG" 2>&1 &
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

info "Starting Caddy on https://127.0.0.1:${PORT} (SNI ${HOST}, bind loopback)"
(
  cd "$GEN"
  caddy run --config ./Caddyfile --adapter caddyfile >"$LOGFILE" 2>&1 &
  echo $! >"$CADDY_PIDFILE"
)

sclient_verify() {
  # Require hostname verification + fail closed on verify errors; capture full transcript.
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

ready=0
i=0
while [ "$i" -lt 50 ]; do
  rc="$(sclient_verify "$GEN/sclient-ready.txt")"
  if [ "$rc" = "0" ]; then
    ready=1
    break
  fi
  i=$((i + 1))
  sleep 0.1
done
[ "$ready" = 1 ] || die "Caddy did not become ready with verified TLS; see $LOGFILE and $GEN/sclient-ready.txt"

info "Probing forced hybrid group X25519MLKEM768 (verify_hostname + verify_return_error)"
HYBRID_OUT="$GEN/sclient-hybrid.txt"
HYBRID_RC="$(sclient_verify "$HYBRID_OUT" -groups X25519MLKEM768)"
HYBRID_GROUP="$(extract_group "$HYBRID_OUT")"
HYBRID_VERIFY="$(extract_verify "$HYBRID_OUT")"

info "Probing default OpenSSL ≥3.5 group preference (verify required)"
DEFAULT_OUT="$GEN/sclient-default.txt"
DEFAULT_RC="$(sclient_verify "$DEFAULT_OUT")"
DEFAULT_GROUP="$(extract_group "$DEFAULT_OUT")"
DEFAULT_VERIFY="$(extract_verify "$DEFAULT_OUT")"

# Staging hybrid verified only when s_client exits 0, verify=0, and group matches.
HYBRID_OK=0
if [ "$HYBRID_RC" = "0" ] && [ "${HYBRID_VERIFY:-}" = "0" ] && [ "${HYBRID_GROUP:-}" = "X25519MLKEM768" ]; then
  HYBRID_OK=1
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

# OPENSSL_CONF forcing hybrid-only client groups for the app connection evidence.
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

APP_PROBE_JSON="$GEN/app-https-probe.json"
APP_PROBE_RC=2
APP_HYBRID_VERIFIED=0
if [ -n "${APP_PYTHON:-}" ]; then
  info "App HTTPS register+/send via $APP_PYTHON (hybrid-only OPENSSL_CONF Groups)"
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

# Report writer: prefer app Python; .venv-pqc is crypto-inventory fallback only.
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
export COR15_DEFAULT_RC="$DEFAULT_RC"
export COR15_DEFAULT_GROUP="${DEFAULT_GROUP:-}"
export COR15_DEFAULT_VERIFY="${DEFAULT_VERIFY:-}"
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

# Secondary stdlib probe with whatever PYTHON_BIN is (may be classical).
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
except Exception as e:  # noqa: BLE001 — probe
    py_probe["error"] = f"{type(e).__name__}: {e}"

(gen / "python-ssl-probe.json").write_text(json.dumps(py_probe, indent=2) + "\n")

hybrid_group = os.environ.get("COR15_HYBRID_GROUP") or None
hybrid_verify_raw = os.environ.get("COR15_HYBRID_VERIFY") or ""
default_group = os.environ.get("COR15_DEFAULT_GROUP") or None
default_verify_raw = os.environ.get("COR15_DEFAULT_VERIFY") or ""
hybrid_ok = os.environ.get("COR15_HYBRID_OK") == "1"
app_hybrid = os.environ.get("COR15_APP_HYBRID_VERIFIED") == "1"
app_py = os.environ.get("COR15_APP_PYTHON") or None

def _int_or_none(s: str):
    return int(s) if s.isdigit() else None

report = {
    "cor": "COR-15",
    "issue": 48,
    "host": platform.node(),
    "platform": platform.platform(),
    "caddy": {
        "path": shutil.which("caddy"),
        "version": os.environ.get("COR15_CADDY_VER"),
        "listen": f"https://127.0.0.1:{port}",
        "server_name": host,
        "bind": "127.0.0.1",
        "curves": ["x25519mlkem768", "x25519"],
        "upstream": f"127.0.0.1:{os.environ.get('COR15_RELAY_PORT')}",
        "cleanup": "PID-scoped kill only (no global caddy stop)",
    },
    "relay": {
        "python": os.environ.get("COR15_RELAY_PY"),
        "bind": "127.0.0.1",
        "port": int(os.environ.get("COR15_RELAY_PORT", "0")),
        "sealed_edu_root": os.environ.get("COR15_EDU_ROOT"),
        "educational_relay": True,
        "classical_messaging": False,
    },
    "openssl_client": {
        "path": os.environ.get("COR15_OPENSSL_BIN"),
        "version": os.environ.get("COR15_OPENSSL_VER"),
        "verify_hostname": host,
        "verify_return_error": True,
        "forced_groups_probe": {
            "groups": "X25519MLKEM768",
            "exit_code": int(os.environ.get("COR15_HYBRID_RC", "1")),
            "negotiated_group": hybrid_group,
            "verify_return_code": _int_or_none(hybrid_verify_raw),
            "hybrid_negotiation_verified": hybrid_ok,
            "requires_successful_exit": True,
        },
        "default_preference_probe": {
            "exit_code": int(os.environ.get("COR15_DEFAULT_RC", "1")),
            "negotiated_group": default_group,
            "verify_return_code": _int_or_none(default_verify_raw),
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
        "hybrid_evidence_method": (
            "OPENSSL_CONF system_default Groups=X25519MLKEM768 + successful "
            "CERT_REQUIRED handshake for /register and /send"
            if app_hybrid
            else None
        ),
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
        "App HTTPS register+/send probe failed: "
        + str(app_probe.get("error") or f"exit {os.environ.get('COR15_APP_PROBE_RC')}")
    )
elif not app_hybrid:
    report["blockers"].append(
        "App HTTPS path succeeded but hybrid negotiation was not evidenced "
        f"(ssl={app_probe.get('ssl_openssl_version')})"
    )
if not report["docker_present"]:
    report["blockers"].append(
        "Docker unavailable on this host (optional; host Caddy used instead)"
    )

out = gen / "harness-report.json"
out.write_text(json.dumps(report, indent=2) + "\n")
print(json.dumps(report, indent=2))
# Exit 0 when staging OpenSSL↔Caddy hybrid is verified; app hybrid is reported
# separately (COR-15 Complete requires app verification).
sys.exit(0 if hybrid_ok else 2)
PY
PY_RC=$?

echo
if [ "$PY_RC" -eq 0 ]; then
  info "VERIFIED: staging Caddy ↔ OpenSSL≥3.5 negotiated X25519MLKEM768 (verify_hostname + verify_return_error, exit 0)."
  if [ "$APP_HYBRID_VERIFIED" = "1" ]; then
    info "VERIFIED: app interpreter HTTPS register+/send negotiated hybrid (OPENSSL_CONF Groups=X25519MLKEM768)."
  else
    info "NOT verified / incomplete: application hybrid negotiation — see blockers in $REPORT"
  fi
  info "Report: $REPORT"
  exit 0
fi

info "BLOCKED/FAILED: hybrid negotiation not evidenced. See $REPORT and $GEN/sclient-hybrid.txt"
exit 2
