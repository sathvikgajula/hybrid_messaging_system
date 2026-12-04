#!/usr/bin/env bash
# COR-15: reproducible local hybrid TLS staging harness (Caddy + OpenSSL ≥3.5).
# Does not modify system Python/OpenSSL. Never disables certificate verification.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
STAGING="$ROOT/deploy/tls-staging"
GEN="$STAGING/.generated"
PORT="${COR15_TLS_PORT:-18443}"
HOST="${COR15_TLS_HOST:-localhost}"
REPORT="$GEN/harness-report.json"
PIDFILE="$GEN/caddy.pid"
LOGFILE="$GEN/caddy.log"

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
  # Prefer ripgrep; fall back to sed.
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

cleanup() {
  if [ -f "$PIDFILE" ]; then
    pid="$(cat "$PIDFILE" 2>/dev/null || true)"
    if [ -n "${pid:-}" ] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
    rm -f "$PIDFILE"
  fi
  if command -v caddy >/dev/null 2>&1; then
    HOME="$GEN" caddy stop >/dev/null 2>&1 || true
  fi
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

info "Generating local test CA + localhost leaf under $GEN"
"$OPENSSL_BIN" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout "$GEN/ca.key" -out "$GEN/ca.crt" -days 3 -nodes \
  -subj "/CN=Sealed COR-15 Test CA" >/dev/null 2>&1

"$OPENSSL_BIN" req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout "$GEN/server.key" -out "$GEN/server.csr" -nodes \
  -subj "/CN=${HOST}" >/dev/null 2>&1

cat > "$GEN/server.ext" <<EOF
subjectAltName=DNS:${HOST},DNS:localhost,IP:127.0.0.1
extendedKeyUsage=serverAuth
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
EOF

"$OPENSSL_BIN" x509 -req -in "$GEN/server.csr" \
  -CA "$GEN/ca.crt" -CAkey "$GEN/ca.key" -CAcreateserial \
  -out "$GEN/server.crt" -days 3 -extfile "$GEN/server.ext" >/dev/null 2>&1

# Relative paths avoid Caddyfile breakage when the repo path contains spaces.
cat > "$GEN/Caddyfile" <<EOF
{
	auto_https off
	admin off
}
https://${HOST}:${PORT} {
	tls server.crt server.key {
		curves x25519mlkem768 x25519
	}
	respond "cor15-tls-staging-ok" 200
}
EOF

export HOME="$GEN"
export XDG_DATA_HOME="$GEN/xdg-data"
export XDG_CONFIG_HOME="$GEN/xdg-config"
mkdir -p "$XDG_DATA_HOME" "$XDG_CONFIG_HOME"

cleanup
info "Starting Caddy on https://${HOST}:${PORT}"
(
  cd "$GEN"
  # shellcheck disable=SC2028
  caddy run --config ./Caddyfile --adapter caddyfile >"$LOGFILE" 2>&1 &
  echo $! >"$PIDFILE"
)

ready=0
i=0
while [ "$i" -lt 50 ]; do
  if "$OPENSSL_BIN" s_client -connect "127.0.0.1:${PORT}" -servername "$HOST" \
      -CAfile "$GEN/ca.crt" -tls1_3 </dev/null >/dev/null 2>&1; then
    ready=1
    break
  fi
  i=$((i + 1))
  sleep 0.1
done
[ "$ready" = 1 ] || die "Caddy did not become ready; see $LOGFILE"

info "Probing forced hybrid group X25519MLKEM768"
HYBRID_OUT="$GEN/sclient-hybrid.txt"
set +e
"$OPENSSL_BIN" s_client -connect "127.0.0.1:${PORT}" -servername "$HOST" \
  -CAfile "$GEN/ca.crt" -groups X25519MLKEM768 -tls1_3 </dev/null \
  >"$HYBRID_OUT" 2>&1
HYBRID_RC=$?
set -e
HYBRID_GROUP="$(extract_group "$HYBRID_OUT")"
HYBRID_VERIFY="$(extract_verify "$HYBRID_OUT")"

info "Probing default OpenSSL ≥3.5 group preference"
DEFAULT_OUT="$GEN/sclient-default.txt"
set +e
"$OPENSSL_BIN" s_client -connect "127.0.0.1:${PORT}" -servername "$HOST" \
  -CAfile "$GEN/ca.crt" -tls1_3 </dev/null \
  >"$DEFAULT_OUT" 2>&1
DEFAULT_RC=$?
set -e
DEFAULT_GROUP="$(extract_group "$DEFAULT_OUT")"
DEFAULT_VERIFY="$(extract_verify "$DEFAULT_OUT")"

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

if [ -z "${PYTHON_BIN:-}" ]; then
  for cand in \
    "$ROOT/.venv-pqc/bin/python" \
    "$ROOT/../hybrid_messaging_system/.venv-pqc/bin/python"
  do
    if [ -x "$cand" ]; then
      PYTHON_BIN="$cand"
      break
    fi
  done
  PYTHON_BIN="${PYTHON_BIN:-$(command -v python3)}"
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

set +e
"$PYTHON_BIN" - <<'PY'
import json, os, platform, shutil, ssl, socket, sys
from pathlib import Path

host = os.environ["COR15_HOST"]
port = int(os.environ["COR15_PORT"])
ca = os.environ["COR15_CA"]
gen = Path(os.environ["COR15_GEN"])

py_probe = {
    "python": sys.version.split()[0],
    "executable": sys.executable,
    "ssl_openssl_version": ssl.OPENSSL_VERSION,
    "verify_mode": "CERT_REQUIRED",
    "check_hostname": True,
    "negotiated_group": None,
    "tls_version": None,
    "connected": False,
    "error": None,
    "application_hybrid_verified": False,
    "note": (
        "Python ssl uses the interpreter-linked OpenSSL; "
        "hybrid requires OpenSSL ≥3.5 in that link."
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
            py_probe["application_hybrid_verified"] = False
            if "3.0." in ssl.OPENSSL_VERSION or "LibreSSL" in ssl.OPENSSL_VERSION:
                py_probe["note"] = (
                    "Connected with certificate verification ON, but interpreter "
                    "OpenSSL cannot negotiate X25519MLKEM768; hybrid app path "
                    "remains unverified."
                )
except Exception as e:  # noqa: BLE001 — probe
    py_probe["error"] = f"{type(e).__name__}: {e}"

(gen / "python-ssl-probe.json").write_text(json.dumps(py_probe, indent=2) + "\n")

hybrid_group = os.environ.get("COR15_HYBRID_GROUP") or None
hybrid_verify_raw = os.environ.get("COR15_HYBRID_VERIFY") or ""
default_group = os.environ.get("COR15_DEFAULT_GROUP") or None
default_verify_raw = os.environ.get("COR15_DEFAULT_VERIFY") or ""
hybrid_ok = hybrid_group == "X25519MLKEM768" and hybrid_verify_raw == "0"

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
        "listen": f"https://{host}:{port}",
        "curves": ["x25519mlkem768", "x25519"],
    },
    "openssl_client": {
        "path": os.environ.get("COR15_OPENSSL_BIN"),
        "version": os.environ.get("COR15_OPENSSL_VER"),
        "forced_groups_probe": {
            "groups": "X25519MLKEM768",
            "exit_code": int(os.environ.get("COR15_HYBRID_RC", "1")),
            "negotiated_group": hybrid_group,
            "verify_return_code": _int_or_none(hybrid_verify_raw),
            "hybrid_negotiation_verified": hybrid_ok,
        },
        "default_preference_probe": {
            "exit_code": int(os.environ.get("COR15_DEFAULT_RC", "1")),
            "negotiated_group": default_group,
            "verify_return_code": _int_or_none(default_verify_raw),
        },
    },
    "http_fetch_curl": {
        "http_code": os.environ.get("COR15_CURL_HTTP") or None,
        "body": os.environ.get("COR15_CURL_BODY") or None,
        "note": "macOS curl often uses Secure Transport; success does not prove hybrid KE.",
    },
    "python_ssl_probe": py_probe,
    "docker_present": bool(shutil.which("docker")),
    "system_openssl_untouched": True,
    "certificate_verification": "required (local test CA)",
    "application_client_hybrid_verified": False,
    "staging_hybrid_server_client_verified": hybrid_ok,
    "blockers": [],
}
if not hybrid_ok:
    report["blockers"].append(
        "OpenSSL s_client did not negotiate X25519MLKEM768 with verify=0"
    )
if not report["docker_present"]:
    report["blockers"].append(
        "Docker unavailable on this host (optional; host Caddy used instead)"
    )
if not py_probe.get("application_hybrid_verified"):
    report["blockers"].append(
        "Application Python ssl path does not negotiate X25519MLKEM768 "
        f"(ssl={py_probe.get('ssl_openssl_version')})"
    )

out = gen / "harness-report.json"
out.write_text(json.dumps(report, indent=2) + "\n")
print(json.dumps(report, indent=2))
sys.exit(0 if hybrid_ok else 2)
PY
PY_RC=$?

echo
if [ "$PY_RC" -eq 0 ]; then
  info "VERIFIED: staging Caddy ↔ OpenSSL≥3.5 negotiated X25519MLKEM768 (verify return code 0)."
  info "NOT verified: Sealed application Python ssl/client stack hybrid negotiation."
  info "Report: $REPORT"
  exit 0
fi

info "BLOCKED/FAILED: hybrid negotiation not evidenced. See $REPORT and $GEN/sclient-hybrid.txt"
exit 2
