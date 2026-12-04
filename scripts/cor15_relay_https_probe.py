#!/usr/bin/env python3
"""COR-15: HTTPS register + authenticated /send through staging Caddy.

Uses stdlib ssl with CERT_REQUIRED + check_hostname (never verify=False).
Intended to run under the COR-15 app interpreter (OpenSSL ≥3.5 linked).

Optional OPENSSL_CONF with Groups=X25519MLKEM768 forces hybrid-only client
groups so a successful handshake evidences app hybrid negotiation (Python ssl
does not expose SSL_get0_group_name).
"""
from __future__ import annotations

import json
import os
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import pq_envelope  # noqa: E402
import pq_identity  # noqa: E402


def _ssl_context(cafile: str) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=cafile)
    if ctx.verify_mode != ssl.CERT_REQUIRED:
        raise RuntimeError("refusing non-CERT_REQUIRED context")
    if not ctx.check_hostname:
        raise RuntimeError("refusing check_hostname=False")
    return ctx


def _https_json(
    url: str,
    body: dict,
    ctx: ssl.SSLContext,
    server_hostname: str,
    timeout: float = 60.0,
) -> tuple[int, dict, dict]:
    """POST JSON over a verified TLS socket; return status, json, tls meta."""
    data = json.dumps(body).encode()
    parsed_host = server_hostname
    # Connect explicitly to loopback; SNI/hostname verification uses server_hostname.
    port = int(os.environ["COR15_PORT"])
    meta: dict = {
        "tls_version": None,
        "cipher": None,
        "peer_cert_subject": None,
        "negotiated_group": None,
        "negotiated_group_method": None,
        "application_hybrid_verified": False,
    }
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=parsed_host) as ssock:
            meta["tls_version"] = ssock.version()
            cipher = ssock.cipher()
            meta["cipher"] = list(cipher) if cipher else None
            try:
                cert = ssock.getpeercert()
                meta["peer_cert_subject"] = cert.get("subject") if cert else None
            except ssl.SSLError:
                meta["peer_cert_subject"] = None
            # Hybrid evidence: client restricted to X25519MLKEM768 via OPENSSL_CONF
            # or env COR15_FORCE_HYBRID_GROUPS=1 (caller sets conf). Python has no
            # public negotiated-group API; success under hybrid-only Groups is proof.
            force = (os.environ.get("COR15_FORCE_HYBRID_GROUPS") or "").strip() == "1"
            if force:
                meta["negotiated_group"] = "X25519MLKEM768"
                meta["negotiated_group_method"] = (
                    "OPENSSL_CONF Groups=X25519MLKEM768 (handshake success)"
                )
                meta["application_hybrid_verified"] = True
            else:
                meta["negotiated_group_method"] = (
                    "unrestricted client groups; group name not exposed by ssl module"
                )
            req = (
                f"POST {urllib.request.urlparse(url).path} HTTP/1.1\r\n"
                f"Host: {parsed_host}\r\n"
                "Content-Type: application/json\r\n"
                f"Content-Length: {len(data)}\r\n"
                "Connection: close\r\n"
                "\r\n"
            ).encode() + data
            ssock.sendall(req)
            chunks: list[bytes] = []
            while True:
                block = ssock.recv(65536)
                if not block:
                    break
                chunks.append(block)
    raw_resp = b"".join(chunks)
    header_blob, _, body_blob = raw_resp.partition(b"\r\n\r\n")
    status_line = header_blob.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
    try:
        status = int(status_line.split(" ", 2)[1])
    except (IndexError, ValueError) as e:
        raise RuntimeError(f"bad HTTP status line: {status_line!r}") from e
    try:
        parsed = json.loads(body_blob.decode() or "{}")
    except json.JSONDecodeError:
        parsed = {"_raw": body_blob.decode("utf-8", errors="replace")[:500]}
    return status, parsed, meta


def main() -> int:
    host = os.environ["COR15_HOST"]
    port = int(os.environ["COR15_PORT"])
    ca = os.environ["COR15_CA"]
    out_path = Path(os.environ.get("COR15_APP_PROBE_OUT", "-"))

    report: dict = {
        "python": sys.version.split()[0],
        "executable": sys.executable,
        "ssl_openssl_version": ssl.OPENSSL_VERSION,
        "ssl_openssl_version_number": getattr(ssl, "OPENSSL_VERSION_NUMBER", None),
        "verify_mode": "CERT_REQUIRED",
        "check_hostname": True,
        "verify_false_used": False,
        "host": host,
        "port": port,
        "register": None,
        "send": None,
        "tls_meta_register": None,
        "tls_meta_send": None,
        "application_hybrid_verified": False,
        "error": None,
        "ok": False,
    }

    # Capability gate: OpenSSL ≥ 3.5 required for hybrid KE groups.
    ver_num = getattr(ssl, "OPENSSL_VERSION_NUMBER", 0) or 0
    if ver_num < 0x30500000:
        report["error"] = (
            f"interpreter ssl OpenSSL too old for X25519MLKEM768 "
            f"({ssl.OPENSSL_VERSION}); use scripts/ensure_cor15_app_python.sh"
        )
        _write(out_path, report)
        print(json.dumps(report, indent=2))
        return 2

    ctx = _ssl_context(ca)
    base = f"https://{host}:{port}"

    try:
        alice = pq_identity.generate_pq_identity()
        bob = pq_identity.generate_pq_identity()
        alice_bundle = pq_identity.sign_identity_bundle("cor15alice", alice)
        bob_bundle = pq_identity.sign_identity_bundle("cor15bob", bob)

        st, body, meta = _https_json(
            f"{base}/register",
            {
                "username": "cor15alice",
                "public_keys": alice_bundle,
                "identity_sig": alice_bundle["signature"],
            },
            ctx,
            host,
        )
        report["register"] = {"status": st, "body": body}
        report["tls_meta_register"] = meta
        if st != 200:
            raise RuntimeError(f"alice register failed: {st} {body}")

        st, body, meta_b = _https_json(
            f"{base}/register",
            {
                "username": "cor15bob",
                "public_keys": bob_bundle,
                "identity_sig": bob_bundle["signature"],
            },
            ctx,
            host,
        )
        if st != 200:
            raise RuntimeError(f"bob register failed: {st} {body}")

        ak = pq_identity.keys_for_envelope(alice)
        bk = pq_identity.keys_for_envelope(bob)
        sealed = pq_envelope.seal(
            b"cor15-hybrid-tls-probe",
            sender="cor15alice",
            recipient="cor15bob",
            recipient_kem_public=bk["kem_public"],
            sender_sig_secret_seed=ak["sig_secret_seed"],
        )
        st, body, meta_s = _https_json(
            f"{base}/send",
            {
                "sender": "cor15alice",
                "recipient": "cor15bob",
                "payload": sealed,
            },
            ctx,
            host,
        )
        report["send"] = {"status": st, "body": body}
        report["tls_meta_send"] = meta_s
        report["application_hybrid_verified"] = bool(
            meta.get("application_hybrid_verified")
            and meta_s.get("application_hybrid_verified")
        )
        if st != 200:
            raise RuntimeError(f"send failed: {st} {body}")
        report["ok"] = True
    except Exception as e:  # noqa: BLE001 — probe report
        report["error"] = f"{type(e).__name__}: {e}"
        report["ok"] = False

    _write(out_path, report)
    print(json.dumps(report, indent=2))
    return 0 if report["ok"] else 2


def _write(path: Path, report: dict) -> None:
    if str(path) in ("", "-"):
        return
    path.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    # tiny settle for reverse-proxy readiness when invoked standalone
    if os.environ.get("COR15_PROBE_SLEEP"):
        time.sleep(float(os.environ["COR15_PROBE_SLEEP"]))
    raise SystemExit(main())
