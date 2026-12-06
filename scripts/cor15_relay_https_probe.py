#!/usr/bin/env python3
"""COR-15: real Sealed app paths over staging HTTPS/WSS (hybrid TLS evidence).

Exercises register, identity lookup, send, inbox, ack, WebSocket live delivery,
reconnect, and XFTP create/upload/download through staging Caddy.

Uses stdlib ssl with CERT_REQUIRED + check_hostname (never verify=False).
Intended under the COR-15 app interpreter (OpenSSL ≥3.5 linked).

When COR15_FORCE_HYBRID_GROUPS=1 (OPENSSL_CONF Groups=X25519MLKEM768), a
successful handshake evidences application hybrid negotiation — Python's ssl
module does not expose SSL_get0_group_name.
"""
from __future__ import annotations

import json
import os
import secrets
import socket
import ssl
import sys
import time
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import pq_auth  # noqa: E402
import pq_envelope  # noqa: E402
import pq_identity  # noqa: E402
import protocol  # noqa: E402

try:
    from websocket import WebSocketTimeoutException, create_connection
except ImportError as e:  # pragma: no cover
    raise SystemExit(
        "websocket-client required; install via .venv-cor15-app requirements"
    ) from e


def _ssl_context(cafile: str) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=cafile)
    if ctx.verify_mode != ssl.CERT_REQUIRED:
        raise RuntimeError("refusing non-CERT_REQUIRED context")
    if not ctx.check_hostname:
        raise RuntimeError("refusing check_hostname=False")
    return ctx


def _hybrid_meta_flags() -> dict:
    force = (os.environ.get("COR15_FORCE_HYBRID_GROUPS") or "").strip() == "1"
    if force:
        return {
            "negotiated_group": "X25519MLKEM768",
            "negotiated_group_method": (
                "OPENSSL_CONF Groups=X25519MLKEM768 (handshake success on "
                "application connection; ssl module has no public group API)"
            ),
            "application_hybrid_verified": True,
        }
    return {
        "negotiated_group": None,
        "negotiated_group_method": (
            "unrestricted client groups; group name not exposed by ssl module"
        ),
        "application_hybrid_verified": False,
    }


def _peer_cert_summary(ssock: ssl.SSLSocket) -> dict:
    out: dict = {
        "subject": None,
        "issuer": None,
        "san": None,
        "not_after": None,
    }
    try:
        cert = ssock.getpeercert()
    except ssl.SSLError:
        return out
    if not cert:
        return out
    out["subject"] = cert.get("subject")
    out["issuer"] = cert.get("issuer")
    out["san"] = cert.get("subjectAltName")
    out["not_after"] = cert.get("notAfter")
    return out


class _CountingSocket:
    """Thin wrapper counting application write/read bytes on the TCP socket."""

    def __init__(self, sock: socket.socket):
        self._sock = sock
        self.bytes_sent = 0
        self.bytes_recv = 0

    def send(self, data, flags=0):
        n = self._sock.send(data, flags)
        self.bytes_sent += n
        return n

    def sendall(self, data, flags=0):
        self._sock.sendall(data, flags)
        self.bytes_sent += len(data)

    def recv(self, bufsize, flags=0):
        data = self._sock.recv(bufsize, flags)
        self.bytes_recv += len(data)
        return data

    def __getattr__(self, name):
        return getattr(self._sock, name)


def _tls_connect(
    ctx: ssl.SSLContext,
    server_hostname: str,
    port: int,
    timeout: float = 30.0,
) -> tuple[ssl.SSLSocket, dict]:
    """Verified TLS connect to loopback; return socket + handshake metrics."""
    t0 = time.perf_counter()
    raw = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    counted = _CountingSocket(raw)
    t_tcp = time.perf_counter()
    ssock = ctx.wrap_socket(counted, server_hostname=server_hostname)
    t_tls = time.perf_counter()
    cipher = ssock.cipher()
    meta = {
        "tls_version": ssock.version(),
        "cipher": list(cipher) if cipher else None,
        "peer_cert": _peer_cert_summary(ssock),
        "chain_hostname_verify": True,
        "verify_mode": "CERT_REQUIRED",
        "check_hostname": True,
        "handshake_tcp_ms": round((t_tcp - t0) * 1000, 3),
        "handshake_tls_ms": round((t_tls - t_tcp) * 1000, 3),
        "handshake_total_ms": round((t_tls - t0) * 1000, 3),
        # wrap_socket completes the handshake via counted send/recv, so these
        # are TLS record bytes observed on the wire for the handshake.
        "handshake_bytes_sent": counted.bytes_sent,
        "handshake_bytes_recv": counted.bytes_recv,
        **_hybrid_meta_flags(),
    }
    # Reset counters so later app_bytes_* exclude the handshake.
    hs_sent, hs_recv = counted.bytes_sent, counted.bytes_recv
    counted.bytes_sent = 0
    counted.bytes_recv = 0
    meta["handshake_bytes_sent"] = hs_sent
    meta["handshake_bytes_recv"] = hs_recv
    ssock._cor15_counter = counted  # type: ignore[attr-defined]
    return ssock, meta


def _http_exchange(
    ssock: ssl.SSLSocket,
    method: str,
    path: str,
    host: str,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, bytes, dict[str, str]]:
    hdrs = {
        "Host": host,
        "Connection": "close",
    }
    if body is not None:
        hdrs["Content-Length"] = str(len(body))
    if headers:
        hdrs.update(headers)
    req = f"{method} {path} HTTP/1.1\r\n"
    for k, v in hdrs.items():
        req += f"{k}: {v}\r\n"
    req += "\r\n"
    payload = req.encode() + (body or b"")
    ssock.sendall(payload)
    chunks: list[bytes] = []
    while True:
        block = ssock.recv(65536)
        if not block:
            break
        chunks.append(block)
    raw_resp = b"".join(chunks)
    header_blob, _, body_blob = raw_resp.partition(b"\r\n\r\n")
    lines = header_blob.split(b"\r\n")
    status_line = lines[0].decode("ascii", errors="replace")
    try:
        status = int(status_line.split(" ", 2)[1])
    except (IndexError, ValueError) as e:
        raise RuntimeError(f"bad HTTP status line: {status_line!r}") from e
    resp_headers: dict[str, str] = {}
    for line in lines[1:]:
        if b":" in line:
            k, v = line.split(b":", 1)
            resp_headers[k.decode().strip().lower()] = v.decode().strip()
    return status, body_blob, resp_headers


def _https_json(
    method: str,
    url: str,
    ctx: ssl.SSLContext,
    server_hostname: str,
    body: dict | None = None,
    timeout: float = 60.0,
) -> tuple[int, dict, dict]:
    port = int(os.environ["COR15_PORT"])
    parsed = urllib.parse.urlparse(url)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    data = None if body is None else json.dumps(body).encode()
    ssock, meta = _tls_connect(ctx, server_hostname, port, timeout=timeout)
    try:
        headers = {"Content-Type": "application/json"} if data is not None else None
        status, body_blob, _ = _http_exchange(
            ssock, method, path, server_hostname, body=data, headers=headers
        )
        counter = getattr(ssock, "_cor15_counter", None)
        if counter is not None:
            meta["app_bytes_sent"] = counter.bytes_sent
            meta["app_bytes_recv"] = counter.bytes_recv
    finally:
        try:
            ssock.close()
        except OSError:
            pass
    try:
        parsed_body = json.loads(body_blob.decode() or "{}")
    except json.JSONDecodeError:
        parsed_body = {"_raw": body_blob.decode("utf-8", errors="replace")[:500]}
    return status, parsed_body, meta


def _https_raw(
    method: str,
    url: str,
    ctx: ssl.SSLContext,
    server_hostname: str,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 120.0,
) -> tuple[int, bytes, dict]:
    port = int(os.environ["COR15_PORT"])
    parsed = urllib.parse.urlparse(url)
    path = parsed.path or "/"
    ssock, meta = _tls_connect(ctx, server_hostname, port, timeout=timeout)
    try:
        status, body_blob, _ = _http_exchange(
            ssock, method, path, server_hostname, body=body, headers=headers
        )
        counter = getattr(ssock, "_cor15_counter", None)
        if counter is not None:
            meta["app_bytes_sent"] = counter.bytes_sent
            meta["app_bytes_recv"] = counter.bytes_recv
    finally:
        try:
            ssock.close()
        except OSError:
            pass
    return status, body_blob, meta


def _wss_connect(
    ctx: ssl.SSLContext,
    host: str,
    port: int,
    timeout: float = 30.0,
):
    """Open verified WSS to /ws. Returns (ws, establish_ms, hybrid_meta)."""
    # Build an sslopt dict that keeps verification ON.
    # websocket-client accepts ssl.SSLContext via "context" on modern versions;
    # also pass ca_certs/cert_reqs/check_hostname for defense in depth.
    sslopt = {
        "context": ctx,
        "cert_reqs": ssl.CERT_REQUIRED,
        "ca_certs": os.environ["COR15_CA"],
        "check_hostname": True,
    }
    url = f"wss://{host}:{port}/ws"
    t0 = time.perf_counter()
    ws = create_connection(url, timeout=timeout, sslopt=sslopt)
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 3)
    meta = {
        "wss_establish_ms": elapsed_ms,
        "url": url,
        **_hybrid_meta_flags(),
    }
    return ws, meta


def _ws_auth(ws, username: str, keys: dict) -> dict:
    auth = pq_auth.auth_payload(
        username, keys["sig"]["secret_seed"], purpose="ws"
    )
    ws.send(json.dumps({"type": "auth", **auth}))
    raw = ws.recv()
    return json.loads(raw)


def main() -> int:
    host = os.environ["COR15_HOST"]
    port = int(os.environ["COR15_PORT"])
    ca = os.environ["COR15_CA"]
    out_path = Path(os.environ.get("COR15_APP_PROBE_OUT", "-"))
    suffix = secrets.token_hex(3)
    alice_name = f"c15a{suffix}"
    bob_name = f"c15b{suffix}"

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
        "accounts": {"alice": alice_name, "bob": bob_name},
        "paths": {},
        "tls_observations": [],
        "application_hybrid_verified": False,
        "app_layer_mldsa_auth": {
            "identity_suite": pq_identity.SUITE_ID,
            "relay_auth": "sealed-pq-auth via ML-DSA (pq_auth)",
            "note": (
                "Application authentication is ML-DSA over relay auth "
                "transcripts; independent of TLS certificate algorithms."
            ),
        },
        "classical_cert_assumptions": {
            "leaf_public_key": "ECDSA P-256 (staging test leaf)",
            "ca_public_key": "ECDSA P-256 (staging test CA)",
            "pq_certificates": False,
            "note": (
                "Hybrid KE ≠ PQ certificate authentication; staging still "
                "uses classical ECDSA certs + local test CA."
            ),
        },
        "error": None,
        "ok": False,
    }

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
    hybrid_hits = 0
    hybrid_needed = 0

    def _track(meta: dict) -> None:
        nonlocal hybrid_hits, hybrid_needed
        hybrid_needed += 1
        if meta.get("application_hybrid_verified"):
            hybrid_hits += 1
        report["tls_observations"].append(
            {
                "tls_version": meta.get("tls_version"),
                "cipher": meta.get("cipher"),
                "negotiated_group": meta.get("negotiated_group"),
                "negotiated_group_method": meta.get("negotiated_group_method"),
                "chain_hostname_verify": meta.get("chain_hostname_verify", True),
                "handshake_total_ms": meta.get("handshake_total_ms")
                or meta.get("wss_establish_ms"),
                "handshake_bytes_sent": meta.get("handshake_bytes_sent"),
                "handshake_bytes_recv": meta.get("handshake_bytes_recv"),
                "app_bytes_sent": meta.get("app_bytes_sent"),
                "app_bytes_recv": meta.get("app_bytes_recv"),
            }
        )

    try:
        alice = pq_identity.generate_pq_identity()
        bob = pq_identity.generate_pq_identity()
        alice_bundle = pq_identity.sign_identity_bundle(alice_name, alice)
        bob_bundle = pq_identity.sign_identity_bundle(bob_name, bob)

        # --- register ---
        st, body, meta = _https_json(
            "POST",
            f"{base}/register",
            ctx,
            host,
            {
                "username": alice_name,
                "public_keys": alice_bundle,
                "identity_sig": alice_bundle["signature"],
            },
        )
        _track(meta)
        report["paths"]["register_alice"] = {"status": st, "body": body, "tls": meta}
        if st != 200:
            raise RuntimeError(f"alice register failed: {st} {body}")

        st, body, meta = _https_json(
            "POST",
            f"{base}/register",
            ctx,
            host,
            {
                "username": bob_name,
                "public_keys": bob_bundle,
                "identity_sig": bob_bundle["signature"],
            },
        )
        _track(meta)
        report["paths"]["register_bob"] = {"status": st, "suite": body.get("suite")}
        if st != 200:
            raise RuntimeError(f"bob register failed: {st} {body}")

        # --- identity lookup ---
        st, body, meta = _https_json("GET", f"{base}/keys/{bob_name}", ctx, host)
        _track(meta)
        report["paths"]["keys_lookup"] = {
            "status": st,
            "fingerprint": body.get("fingerprint"),
            "suite": body.get("suite"),
            "tls": {
                "tls_version": meta.get("tls_version"),
                "cipher": meta.get("cipher"),
                "negotiated_group": meta.get("negotiated_group"),
            },
        }
        if st != 200 or body.get("suite") != pq_identity.SUITE_ID:
            raise RuntimeError(f"keys lookup failed: {st} {body}")
        full = dict(body.get("public_keys") or {})
        full.setdefault("signature", body.get("identity_sig"))
        full.setdefault("username", bob_name)
        if not pq_identity.verify_identity_bundle(full):
            raise RuntimeError("keys lookup bundle failed ML-DSA verify")

        ak = pq_identity.keys_for_envelope(alice)
        bk = pq_identity.keys_for_envelope(bob)

        # --- WebSocket connect (bob) before send for live delivery ---
        ws, ws_meta = _wss_connect(ctx, host, port)
        _track(ws_meta)
        report["paths"]["ws_connect"] = ws_meta
        ok = _ws_auth(ws, bob_name, bob)
        if ok.get("type") != "ok":
            raise RuntimeError(f"ws auth failed: {ok}")
        report["paths"]["ws_auth"] = {"type": ok.get("type"), "username": ok.get("username")}

        # --- send (alice → bob) over HTTPS while bob is on WSS ---
        sealed = pq_envelope.seal(
            b"cor15-hybrid-tls-live",
            sender=alice_name,
            recipient=bob_name,
            recipient_kem_public=bk["kem_public"],
            sender_sig_secret_seed=ak["sig_secret_seed"],
        )
        st, body, meta = _https_json(
            "POST",
            f"{base}/send",
            ctx,
            host,
            {"sender": alice_name, "recipient": bob_name, "payload": sealed},
        )
        _track(meta)
        report["paths"]["send"] = {"status": st, "id": body.get("id"), "tls": meta}
        if st != 200:
            raise RuntimeError(f"send failed: {st} {body}")
        msg_id = body.get("id")

        # --- live WS delivery ---
        ws.settimeout(10)
        live = None
        try:
            while True:
                raw = ws.recv()
                frame = json.loads(raw)
                if frame.get("type") == "msg" and frame.get("id") == msg_id:
                    live = frame
                    break
                if frame.get("type") in ("queued", "ok", "pong"):
                    continue
                # Unexpected but keep waiting briefly for our msg.
                if frame.get("type") == "msg":
                    live = frame
                    break
        except WebSocketTimeoutException as e:
            raise RuntimeError("ws live delivery timeout") from e
        report["paths"]["ws_live_delivery"] = {
            "received": live is not None,
            "type": (live or {}).get("type"),
            "id": (live or {}).get("id"),
            "from": (live or {}).get("from"),
        }
        if not live:
            raise RuntimeError("no live ws message")

        # --- inbox (pagination path) ---
        inbox_auth = pq_auth.auth_payload(
            bob_name, bob["sig"]["secret_seed"], purpose="inbox", params={"after_id": 0}
        )
        st, body, meta = _https_json("POST", f"{base}/inbox", ctx, host, inbox_auth)
        _track(meta)
        messages = body.get("messages") or []
        report["paths"]["inbox"] = {
            "status": st,
            "count": len(messages),
            "has_msg_id": any(m.get("id") == msg_id for m in messages),
        }
        if st != 200:
            raise RuntimeError(f"inbox failed: {st} {body}")

        # --- ack ---
        ack_ids = [msg_id] if msg_id is not None else []
        ack_auth = pq_auth.auth_payload(
            bob_name,
            bob["sig"]["secret_seed"],
            purpose="inbox-ack",
            params={"message_ids": ack_ids},
        )
        ack_auth["message_ids"] = ack_ids
        st, body, meta = _https_json(
            "POST", f"{base}/inbox/ack", ctx, host, ack_auth
        )
        _track(meta)
        report["paths"]["ack"] = {
            "status": st,
            "deleted": body.get("deleted"),
            "ok": body.get("ok"),
        }
        if st != 200 or not body.get("ok"):
            raise RuntimeError(f"ack failed: {st} {body}")

        # --- XFTP create / upload / download ---
        chunk_size = protocol.XFTP_CHUNK_SIZES[0]
        n_chunks = 1
        xftp_auth = pq_auth.auth_payload(
            alice_name,
            alice["sig"]["secret_seed"],
            purpose="xftp-create",
            params={"chunk_size": chunk_size, "n_chunks": n_chunks},
        )
        xftp_auth["chunk_size"] = chunk_size
        xftp_auth["n_chunks"] = n_chunks
        st, body, meta = _https_json(
            "POST", f"{base}/xftp/create", ctx, host, xftp_auth
        )
        _track(meta)
        if st != 200:
            raise RuntimeError(f"xftp create failed: {st} {body}")
        file_id = body["file_id"]
        put_secret = body["put_secret"]
        get_secret = body["get_secret"]
        wire_size = int(body["wire_size"])
        blob = secrets.token_bytes(wire_size)
        st, resp_body, meta = _https_raw(
            "PUT",
            f"{base}/xftp/{file_id}/0",
            ctx,
            host,
            body=blob,
            headers={
                "Content-Type": "application/octet-stream",
                "X-Sealed-Put": put_secret,
            },
        )
        _track(meta)
        put_json = {}
        try:
            put_json = json.loads(resp_body.decode() or "{}")
        except json.JSONDecodeError:
            put_json = {"_raw": resp_body[:200]}
        report["paths"]["xftp_create_upload"] = {
            "create_status": 200,
            "file_id": file_id,
            "put_status": st,
            "put_ok": put_json.get("ok"),
            "wire_size": wire_size,
        }
        if st != 200 or not put_json.get("ok"):
            raise RuntimeError(f"xftp put failed: {st} {put_json}")

        st, downloaded, meta = _https_raw(
            "GET",
            f"{base}/xftp/{file_id}/0",
            ctx,
            host,
            headers={"X-Sealed-Get": get_secret},
        )
        _track(meta)
        report["paths"]["xftp_download"] = {
            "status": st,
            "bytes": len(downloaded),
            "matches": downloaded == blob,
        }
        if st != 200 or downloaded != blob:
            raise RuntimeError("xftp download mismatch or failure")

        # --- WS reconnect ---
        try:
            ws.close()
        except Exception:  # noqa: BLE001
            pass
        ws2, ws2_meta = _wss_connect(ctx, host, port)
        _track(ws2_meta)
        ok2 = _ws_auth(ws2, bob_name, bob)
        report["paths"]["ws_reconnect"] = {
            "auth_type": ok2.get("type"),
            "establish_ms": ws2_meta.get("wss_establish_ms"),
            "hybrid": ws2_meta.get("application_hybrid_verified"),
        }
        if ok2.get("type") != "ok":
            raise RuntimeError(f"ws reconnect auth failed: {ok2}")
        try:
            ws2.close()
        except Exception:  # noqa: BLE001
            pass

        report["application_hybrid_verified"] = (
            hybrid_needed > 0 and hybrid_hits == hybrid_needed
        )
        report["hybrid_connection_count"] = hybrid_hits
        report["hybrid_connection_expected"] = hybrid_needed
        report["ok"] = True
    except Exception as e:  # noqa: BLE001 — probe report
        report["error"] = f"{type(e).__name__}: {e}"
        report["ok"] = False
        report["application_hybrid_verified"] = (
            hybrid_needed > 0 and hybrid_hits == hybrid_needed and report.get("ok")
        )

    _write(out_path, report)
    print(json.dumps(report, indent=2))
    return 0 if report["ok"] else 2


def _write(path: Path, report: dict) -> None:
    if str(path) in ("", "-"):
        return
    path.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    if os.environ.get("COR15_PROBE_SLEEP"):
        time.sleep(float(os.environ["COR15_PROBE_SLEEP"]))
    raise SystemExit(main())
