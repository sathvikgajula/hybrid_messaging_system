#!/usr/bin/env python3
"""COR-16/17 application-level benchmark harness.

Spawns a real local relay process (``server.run_relay``), exercises PQ HTTP
and WS paths with independent identities, encrypted keyfile persistence, and
authenticated inbox acks.

Honesty rules:
- Sample sizes are reported; do not invent p99 from tiny n.
- XFTP sizes claimed here are only those actually transferred.
- Network bytes are request/response body sizes observed by this harness
  (not full TCP/TLS framing).
- Peak RSS is process ``ps`` RSS for the relay (and harness self via
  ``resource``) — platform-dependent units noted in output.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import resource
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from typing import Any

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import keyfile
import pq_auth
import pq_client
import pq_envelope
import pq_identity
import protocol

try:
    import websocket  # websocket-client
except ImportError:  # pragma: no cover
    websocket = None


INLINE_THRESHOLD = 4 * 1024 * 1024  # client_gui.MAX_INLINE_DURABLE_FILE_BYTES


def _pct(sorted_vals: list[float], p: float) -> float | None:
    if not sorted_vals:
        return None
    if len(sorted_vals) < 20 and p >= 99:
        return None  # refuse p99 from small n
    k = (len(sorted_vals) - 1) * (p / 100.0)
    f = int(k)
    c = min(f + 1, len(sorted_vals) - 1)
    if f == c:
        return sorted_vals[f]
    return sorted_vals[f] + (sorted_vals[c] - sorted_vals[f]) * (k - f)


def _summarize(latencies_ms: list[float], *, label: str) -> dict[str, Any]:
    if not latencies_ms:
        return {"n": 0, "error": "no samples", "label": label}
    s = sorted(latencies_ms)
    out: dict[str, Any] = {
        "n": len(s),
        "mean_ms": round(statistics.mean(s), 3),
        "p50_ms": round(statistics.median(s), 3),
        "min_ms": round(s[0], 3),
        "max_ms": round(s[-1], 3),
        "label": label,
    }
    p95 = _pct(s, 95)
    p99 = _pct(s, 99)
    if p95 is not None and len(s) >= 10:
        out["p95_ms"] = round(p95, 3)
    if p99 is not None:
        out["p99_ms"] = round(p99, 3)
    else:
        out["p99_ms"] = None
        out["p99_note"] = "omitted (n < 20)"
    return out


class NetCounter:
    def __init__(self) -> None:
        self.bytes_sent = 0
        self.bytes_recv = 0
        self.lock = threading.Lock()

    def add(self, sent: int, recv: int) -> None:
        with self.lock:
            self.bytes_sent += int(sent)
            self.bytes_recv += int(recv)

    def snapshot(self) -> dict[str, int]:
        with self.lock:
            return {
                "bytes_sent": self.bytes_sent,
                "bytes_recv": self.bytes_recv,
                "bytes_total": self.bytes_sent + self.bytes_recv,
            }


def _wait_http(url: str, timeout: float = 30.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1) as resp:
                if resp.status == 200:
                    return
        except Exception:
            time.sleep(0.05)
    raise RuntimeError(f"relay not ready: {url}")


def _post(url: str, body: dict, net: NetCounter | None = None) -> tuple[int, Any, float]:
    data = json.dumps(body).encode()
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"}, method="POST"
    )
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            raw = resp.read()
            dt = (time.perf_counter() - t0) * 1000
            if net:
                net.add(len(data), len(raw))
            return resp.status, json.loads(raw.decode()), dt
    except urllib.error.HTTPError as e:
        raw = e.read()
        dt = (time.perf_counter() - t0) * 1000
        if net:
            net.add(len(data), len(raw))
        try:
            parsed = json.loads(raw.decode())
        except Exception:
            parsed = {"detail": raw.decode(errors="replace")}
        return e.code, parsed, dt


def _put(
    url: str, data: bytes, headers: dict, net: NetCounter | None = None
) -> tuple[int, bytes, float]:
    req = urllib.request.Request(url, data=data, headers=headers, method="PUT")
    t0 = time.perf_counter()
    with urllib.request.urlopen(req, timeout=300) as resp:
        raw = resp.read()
        dt = (time.perf_counter() - t0) * 1000
        if net:
            net.add(len(data), len(raw))
        return resp.status, raw, dt


def _get(
    url: str, headers: dict, net: NetCounter | None = None
) -> tuple[int, bytes, float]:
    req = urllib.request.Request(url, headers=headers, method="GET")
    t0 = time.perf_counter()
    with urllib.request.urlopen(req, timeout=300) as resp:
        raw = resp.read()
        dt = (time.perf_counter() - t0) * 1000
        if net:
            net.add(0, len(raw))
        return resp.status, raw, dt


def _rss_kb(pid: int) -> int | None:
    try:
        out = subprocess.check_output(
            ["ps", "-o", "rss=", "-p", str(pid)], text=True
        ).strip()
        return int(out) if out else None
    except Exception:
        return None


def _self_rss_bytes() -> int:
    # macOS: ru_maxrss is bytes; Linux: kilobytes. Document platform.
    return int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)


def _register(base: str, name: str, ident, net: NetCounter) -> dict:
    bundle = pq_identity.sign_identity_bundle(name, ident)
    status, out, _ = _post(
        f"{base}/register",
        {
            "username": name,
            "public_keys": bundle,
            "identity_sig": bundle["signature"],
        },
        net,
    )
    if status != 200:
        raise RuntimeError(f"register {name}: {out}")
    return bundle


def _e2e_direct(
    base: str,
    sender: str,
    recipient: str,
    sender_ident,
    recip_ident,
    plaintext: bytes,
    net: NetCounter,
) -> dict[str, Any]:
    """Seal → /send → /inbox → open → /inbox/ack. Returns timing breakdown."""
    sk = pq_identity.keys_for_envelope(sender_ident)
    rk = pq_identity.keys_for_envelope(recip_ident)
    t_seal0 = time.perf_counter()
    env = pq_envelope.seal(
        plaintext,
        sender=sender,
        recipient=recipient,
        recipient_kem_public=rk["kem_public"],
        sender_sig_secret_seed=sk["sig_secret_seed"],
    )
    seal_ms = (time.perf_counter() - t_seal0) * 1000

    st, body, send_ms = _post(
        f"{base}/send",
        {"sender": sender, "recipient": recipient, "payload": env},
        net,
    )
    if st != 200:
        return {"ok": False, "stage": "send", "status": st, "body": body}

    auth = pq_auth.auth_payload(
        recipient, recip_ident["sig"]["secret_seed"], purpose="inbox", params={"after_id": 0}
    )
    st, page, inbox_ms = _post(f"{base}/inbox", auth, net)
    if st != 200:
        return {"ok": False, "stage": "inbox", "status": st, "body": page}
    msgs = page.get("messages") or []
    if not msgs:
        return {"ok": False, "stage": "inbox_empty"}

    # Prefer the newest matching sender message.
    target = None
    for m in reversed(msgs):
        if m.get("from") == sender:
            target = m
            break
    if target is None:
        target = msgs[-1]
    mid = target["id"]
    payload = target["payload"]

    t_open0 = time.perf_counter()
    pt, ok, reason = pq_envelope.open_envelope(
        payload,
        expected_recipient=recipient,
        recipient_kem_secret_seed=rk["kem_secret_seed"],
        sender_sig_public=sk["sig_public"],
    )
    open_ms = (time.perf_counter() - t_open0) * 1000
    if not ok or pt != plaintext:
        return {
            "ok": False,
            "stage": "open",
            "reason": reason,
            "pt_match": pt == plaintext,
        }

    ack = pq_auth.auth_payload(
        recipient,
        recip_ident["sig"]["secret_seed"],
        purpose="inbox-ack",
        params={"message_ids": [mid]},
    )
    st, acked, ack_ms = _post(f"{base}/inbox/ack", ack, net)
    if st != 200:
        return {"ok": False, "stage": "ack", "status": st, "body": acked}

    total = seal_ms + send_ms + inbox_ms + open_ms + ack_ms
    return {
        "ok": True,
        "seal_ms": seal_ms,
        "send_ms": send_ms,
        "inbox_ms": inbox_ms,
        "open_ms": open_ms,
        "ack_ms": ack_ms,
        "e2e_ms": total,
        "message_id": mid,
    }


def _bench_direct_online(base, alice, bob, alice_id, bob_id, net, n: int) -> dict:
    e2e = []
    errors = 0
    for i in range(n):
        r = _e2e_direct(
            base, alice, bob, alice_id, bob_id, f"online-{i}".encode(), net
        )
        if r.get("ok"):
            e2e.append(r["e2e_ms"])
        else:
            errors += 1
    return {
        "workload": "direct_online_delivery",
        "measures": "seal+/send+/inbox+open+/inbox/ack wall (HTTP)",
        "errors": errors,
        "error_rate": round(errors / max(n, 1), 4),
        "e2e": _summarize(e2e, label="e2e_ms"),
    }


def _bench_offline(base, alice, bob, alice_id, bob_id, net, n: int) -> dict:
    """Sender delivers while recipient has not yet polled; then drain+ack."""
    sk = pq_identity.keys_for_envelope(alice_id)
    rk = pq_identity.keys_for_envelope(bob_id)
    send_lat = []
    errors = 0
    expected = []
    for i in range(n):
        pt = f"offline-{i}".encode()
        env = pq_envelope.seal(
            pt,
            sender=alice,
            recipient=bob,
            recipient_kem_public=rk["kem_public"],
            sender_sig_secret_seed=sk["sig_secret_seed"],
        )
        st, body, send_ms = _post(
            f"{base}/send",
            {"sender": alice, "recipient": bob, "payload": env},
            net,
        )
        if st != 200:
            errors += 1
        else:
            send_lat.append(send_ms)
            expected.append(pt)

    t_drain0 = time.perf_counter()
    opened = 0
    acked = 0
    after_id = 0
    while opened < len(expected):
        auth = pq_auth.auth_payload(
            bob,
            bob_id["sig"]["secret_seed"],
            purpose="inbox",
            params={"after_id": after_id},
        )
        st, page, _ = _post(f"{base}/inbox", auth, net)
        if st != 200:
            errors += 1
            break
        msgs = page.get("messages") or []
        if not msgs:
            break
        ids = []
        for m in msgs:
            if m.get("from") != alice:
                continue
            pt, ok, _reason = pq_envelope.open_envelope(
                m["payload"],
                expected_recipient=bob,
                recipient_kem_secret_seed=rk["kem_secret_seed"],
                sender_sig_public=sk["sig_public"],
            )
            if ok:
                opened += 1
                ids.append(m["id"])
            after_id = max(after_id, int(m["id"]))
        if ids:
            ack = pq_auth.auth_payload(
                bob,
                bob_id["sig"]["secret_seed"],
                purpose="inbox-ack",
                params={"message_ids": ids},
            )
            st, body, _ = _post(f"{base}/inbox/ack", ack, net)
            if st == 200:
                acked += int(body.get("deleted") or 0)
            else:
                errors += 1
        if not page.get("has_more"):
            # May still need another page if after_id paging; break if empty progress.
            if not msgs:
                break
            if not page.get("has_more") and opened >= len(expected):
                break
            if not page.get("has_more"):
                # Try once more from 0 if we used after_id and missed; else stop.
                break
    drain_ms = (time.perf_counter() - t_drain0) * 1000
    return {
        "workload": "offline_delivery",
        "measures": "N durable /send while recipient idle; then inbox drain+open+ack",
        "queued": n,
        "opened": opened,
        "acked": acked,
        "errors": errors,
        "error_rate": round(errors / max(n, 1), 4),
        "send_accept": _summarize(send_lat, label="send_accept_ms"),
        "drain_wall_ms": round(drain_ms, 3),
        "drain_msgs_per_s": round(opened / (drain_ms / 1000.0), 3) if drain_ms > 0 else None,
    }


def _bench_group_fanout(
    base, sender, sender_id, recipients: list[tuple[str, Any]], net, n: int
) -> dict:
    sk = pq_identity.keys_for_envelope(sender_id)
    walls = []
    errors = 0
    for i in range(n):
        members = [sender] + [r[0] for r in recipients]
        packed = protocol.pack_group(
            protocol.new_group_id(),
            f"bench-{len(recipients)}",
            members,
            f"fanout-{i}",
            event="message",
            membership_epoch=1,
        )
        if isinstance(packed, str):
            packed_b = packed.encode()
        else:
            packed_b = packed
        t0 = time.perf_counter()
        ok_all = True
        for name, ident in recipients:
            rk = pq_identity.keys_for_envelope(ident)
            env = pq_envelope.seal(
                packed_b,
                sender=sender,
                recipient=name,
                recipient_kem_public=rk["kem_public"],
                sender_sig_secret_seed=sk["sig_secret_seed"],
            )
            st, body, _ = _post(
                f"{base}/send",
                {"sender": sender, "recipient": name, "payload": env},
                net,
            )
            if st != 200:
                ok_all = False
                errors += 1
        if ok_all:
            walls.append((time.perf_counter() - t0) * 1000)
    return {
        "workload": f"group_fanout_{len(recipients)}",
        "recipients": len(recipients),
        "measures": "pairwise seal+/send wall for all recipients (not membership protocol)",
        "errors": errors,
        "error_rate": round(errors / max(n * len(recipients), 1), 4),
        "fanout_wall": _summarize(walls, label="fanout_wall_ms"),
    }


def _bench_outbox_persist(alice_id, n_sizes: list[int]) -> dict:
    """Encrypted keyfile persist cost as pending_outbox entry count grows."""
    tmp = tempfile.NamedTemporaryFile(suffix=".key", delete=False)
    tmp.close()
    path = tmp.name
    keys = pq_client.serialize_keys_for_keyfile(alice_id)
    samples = []
    try:
        state = {
            "seen": [],
            "rejected": [],
            "chats": {},
            "tofu": {},
            "pending_outbox": {},
            "pending_membership": {},
        }
        session = keyfile.save_keyfile(path, "benchalice", keys, "bench-pass", state)
        for count in n_sizes:
            box = {}
            # ~2 KiB stub sealed payload each — growth sample, not full envelope.
            stub = {"suite": "sealed-pq-v1", "blob": ("x" * 2048), "n": 0}
            for i in range(count):
                stub = {**stub, "n": i}
                box[f"dm:bench:{i}"] = {
                    "to": "benchbob",
                    "payload": stub,
                    "ts": time.time(),
                }
            state["pending_outbox"] = box
            times = []
            for _ in range(5):
                t0 = time.perf_counter()
                session = keyfile.save_keyfile(
                    path,
                    "benchalice",
                    keys,
                    "bench-pass",
                    state,
                    session=session,
                )
                times.append((time.perf_counter() - t0) * 1000)
            # Approximate serialized size
            approx = len(json.dumps(state).encode())
            samples.append(
                {
                    "outbox_entries": count,
                    "approx_state_json_bytes": approx,
                    "persist_warm": _summarize(times, label="persist_warm_ms"),
                }
            )
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    return {
        "workload": "pending_outbox_growth",
        "measures": "warm keyfile persist with growing pending_outbox (encrypted)",
        "samples": samples,
    }


def _xftp_transfer(
    base: str,
    owner: str,
    owner_id,
    size: int,
    net: NetCounter,
) -> dict[str, Any]:
    chunk = protocol.choose_xftp_chunk_size(size)
    n_chunks = protocol.xftp_chunk_count(size, chunk)
    auth = pq_auth.auth_payload(
        owner,
        owner_id["sig"]["secret_seed"],
        purpose="xftp-create",
        params={"chunk_size": chunk, "n_chunks": n_chunks},
    )
    st, xf, create_ms = _post(f"{base}/xftp/create", auth, net)
    if st != 200:
        return {"ok": False, "stage": "create", "status": st, "body": xf}
    file_id = xf["file_id"]
    put_secret = xf["put_secret"]
    get_secret = xf["get_secret"]
    key = os.urandom(32)
    remaining = size
    put_ms = []
    get_ms = []
    t_all0 = time.perf_counter()
    for idx in range(n_chunks):
        plen = min(chunk, remaining)
        plain = os.urandom(plen)
        if plen < chunk:
            plain = plain + (b"\x00" * (chunk - plen))
        blob = protocol.xftp_seal_chunk(
            plain, key, idx, file_id=file_id, suite=protocol.XFTP_SUITE_V2
        )
        st, _, dt = _put(
            f"{base}/xftp/{file_id}/{idx}",
            blob,
            {"X-Sealed-Put": put_secret, "Content-Type": "application/octet-stream"},
            net,
        )
        put_ms.append(dt)
        if st != 200:
            return {"ok": False, "stage": "put", "index": idx, "status": st}
        remaining -= plen
    for idx in range(n_chunks):
        st, got, dt = _get(
            f"{base}/xftp/{file_id}/{idx}",
            {"X-Sealed-Get": get_secret},
            net,
        )
        get_ms.append(dt)
        if st != 200:
            return {"ok": False, "stage": "get", "index": idx, "status": st}
        # Verify decrypt for first and last chunk only (cost control).
        if idx in (0, n_chunks - 1):
            protocol.xftp_open_chunk(
                got, key, idx, file_id=file_id, suite=protocol.XFTP_SUITE_V2
            )
    wall = (time.perf_counter() - t_all0) * 1000
    return {
        "ok": True,
        "size_bytes": size,
        "chunk_size": chunk,
        "n_chunks": n_chunks,
        "create_ms": round(create_ms, 3),
        "put_total_ms": round(sum(put_ms), 3),
        "get_total_ms": round(sum(get_ms), 3),
        "transfer_wall_ms": round(wall, 3),
        "throughput_mib_s": round(
            (size / (1024 * 1024)) / (wall / 1000.0), 3
        )
        if wall > 0
        else None,
        "above_inline_threshold": size > INLINE_THRESHOLD,
    }


def _bench_xftp(base, owner, owner_id, net, sizes: list[int], repeats: int) -> dict:
    runs = []
    errors = 0
    for size in sizes:
        for _ in range(repeats):
            r = _xftp_transfer(base, owner, owner_id, size, net)
            if r.get("ok"):
                runs.append(r)
            else:
                errors += 1
                runs.append(r)
    by_size: dict[str, list] = {}
    for r in runs:
        if not r.get("ok"):
            continue
        key = str(r["size_bytes"])
        by_size.setdefault(key, []).append(r["transfer_wall_ms"])
    summary = {
        k: _summarize(v, label=f"xftp_{k}_wall_ms") for k, v in by_size.items()
    }
    return {
        "workload": "xftp_size_classes",
        "measures": "create+put-all+get-all for each size; decrypt spot-check",
        "inline_threshold_bytes": INLINE_THRESHOLD,
        "sizes_run_bytes": sizes,
        "repeats_per_size": repeats,
        "errors": errors,
        "runs": runs,
        "wall_by_size": summary,
        "not_run": {
            "4GiB": "not executed in this harness run — do not claim complete",
        },
    }


def _bench_ws_delivery(base, alice, bob, alice_id, bob_id, net, n: int) -> dict:
    if websocket is None:
        return {"workload": "ws_online_delivery", "skipped": True, "reason": "websocket-client missing"}
    ws_url = base.replace("http://", "ws://").replace("https://", "wss://") + "/ws"
    sk = pq_identity.keys_for_envelope(alice_id)
    rk = pq_identity.keys_for_envelope(bob_id)
    latencies = []
    errors = 0

    auth = pq_auth.auth_payload(alice, alice_id["sig"]["secret_seed"], purpose="ws")
    auth["type"] = "auth"
    try:
        ws = websocket.create_connection(ws_url, timeout=30)
        # Prevent indefinite recv hang (deadline alone does not interrupt blocking recv).
        ws.settimeout(3.0)
    except Exception as e:
        return {
            "workload": "ws_online_delivery",
            "skipped": True,
            "reason": f"connect failed: {e}",
        }

    def _recv_until(types: set[str], timeout_s: float) -> dict | None:
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            try:
                raw = ws.recv()
            except Exception:
                continue
            net.add(0, len(raw) if isinstance(raw, (bytes, str)) else 0)
            try:
                msg = json.loads(raw)
            except Exception:
                continue
            if msg.get("type") in types:
                return msg
        return None

    try:
        ws.send(json.dumps(auth))
        ok_msg = _recv_until({"ok"}, 10.0)
        if not ok_msg:
            # Drain optional queued frames once more.
            ok_msg = _recv_until({"ok"}, 3.0)
        if not ok_msg:
            return {
                "workload": "ws_online_delivery",
                "ok": False,
                "reason": "auth failed or timed out",
            }

        for i in range(n):
            env = pq_envelope.seal(
                f"ws-{i}".encode(),
                sender=alice,
                recipient=bob,
                recipient_kem_public=rk["kem_public"],
                sender_sig_secret_seed=sk["sig_secret_seed"],
            )
            frame = json.dumps({"type": "send", "to": bob, "payload": env})
            t0 = time.perf_counter()
            ws.send(frame)
            net.add(len(frame.encode()), 0)
            sent_msg = _recv_until({"sent", "error"}, 10.0)
            if not sent_msg or sent_msg.get("type") != "sent":
                errors += 1
                continue
            # Recipient HTTP inbox + open + ack (authenticated)
            auth_i = pq_auth.auth_payload(
                bob,
                bob_id["sig"]["secret_seed"],
                purpose="inbox",
                params={"after_id": 0},
            )
            st, page, _ = _post(f"{base}/inbox", auth_i, net)
            if st != 200:
                errors += 1
                continue
            msgs = [m for m in (page.get("messages") or []) if m.get("from") == alice]
            if not msgs:
                errors += 1
                continue
            m = msgs[-1]
            pt, ok, _reason = pq_envelope.open_envelope(
                m["payload"],
                expected_recipient=bob,
                recipient_kem_secret_seed=rk["kem_secret_seed"],
                sender_sig_public=sk["sig_public"],
            )
            if not ok or pt != f"ws-{i}".encode():
                errors += 1
                continue
            ack = pq_auth.auth_payload(
                bob,
                bob_id["sig"]["secret_seed"],
                purpose="inbox-ack",
                params={"message_ids": [m["id"]]},
            )
            st, _, _ = _post(f"{base}/inbox/ack", ack, net)
            if st != 200:
                errors += 1
                continue
            latencies.append((time.perf_counter() - t0) * 1000)
    finally:
        try:
            ws.close()
        except Exception:
            pass

    return {
        "workload": "ws_online_delivery",
        "measures": "WS send + HTTP inbox/open/ack (plain ws:// loopback, not WSS/TLS)",
        "transport": "ws:// (not wss)",
        "errors": errors,
        "error_rate": round(errors / max(n, 1), 4),
        "e2e": _summarize(latencies, label="ws_e2e_ms"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="COR-16/17 application bench harness")
    parser.add_argument("--port", type=int, default=int(os.environ.get("SEALED_APP_BENCH_PORT", "8791")))
    parser.add_argument("--online-n", type=int, default=30)
    parser.add_argument("--offline-n", type=int, default=20)
    parser.add_argument("--fanout2-n", type=int, default=15)
    parser.add_argument("--fanout4-n", type=int, default=10)
    parser.add_argument("--ws-n", type=int, default=15)
    parser.add_argument("--xftp-repeats", type=int, default=3)
    parser.add_argument(
        "--xftp-10mib",
        action="store_true",
        default=True,
        help="Include 10 MiB XFTP class (default on)",
    )
    parser.add_argument("--no-xftp-10mib", action="store_true")
    parser.add_argument(
        "--out",
        default=os.environ.get("SEALED_APP_BENCH_OUT", ""),
        help="Write JSON results to path",
    )
    args = parser.parse_args()
    do_10mib = args.xftp_10mib and not args.no_xftp_10mib

    port = args.port
    base = f"http://127.0.0.1:{port}"
    db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    db.close()
    xftp_dir = tempfile.mkdtemp(prefix="sealed-xftp-bench-")
    env = os.environ.copy()
    env["SEALED_DB"] = db.name
    env["SEALED_XFTP_DIR"] = xftp_dir
    env["SEALED_BIND"] = "127.0.0.1"
    env["SEALED_PORT"] = str(port)
    # Production rate limits for honesty; sample counts stay under pair 40/min.
    env.pop("SEALED_TESTING", None)

    # Use a file for relay stderr — PIPE deadlocks when the parent later
    # reads stderr while uvicorn is still alive and writing logs.
    relay_err = tempfile.NamedTemporaryFile(
        prefix="sealed-relay-err-", suffix=".log", delete=False
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", "import server; server.run_relay()"],
        cwd=ROOT,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=relay_err,
    )
    net = NetCounter()
    rss_samples = []
    stop_rss = threading.Event()

    def rss_loop():
        while not stop_rss.wait(0.25):
            kb = _rss_kb(proc.pid)
            if kb is not None:
                rss_samples.append(kb)

    rss_thread = threading.Thread(target=rss_loop, daemon=True)
    rss_thread.start()

    results: dict[str, Any] = {
        "harness": "scripts/app_bench_cor16.py",
        "commit": subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
        ).strip(),
        "hardware": {
            "platform": platform.platform(),
            "processor": platform.processor() or platform.machine(),
            "python": sys.version.split()[0],
            "cryptography": __import__("cryptography").__version__,
        },
        "metric_notes": {
            "e2e_ms": "Client seal + HTTP /send + /inbox + open + /inbox/ack",
            "network_bytes": "HTTP/WS application payload sizes observed by harness only",
            "relay_peak_rss_kb": "macOS/Linux ps RSS (kilobytes) peak sampled ~4 Hz",
            "harness_ru_maxrss": "resource.ru_maxrss — bytes on macOS, KB on Linux",
            "xftp_4GiB": "NOT run — explicitly incomplete for max-size capacity",
            "wss": "WS sampled on ws:// loopback; WSS/hybrid TLS is COR-15 surface",
        },
        "workloads": {},
    }

    try:
        _wait_http(base + "/")
        # Stay within production /register budget (8/hour/IP): exactly 8 accounts.
        # Pair isolation via distinct sender where needed; recipients reused after
        # the IP send-window pace where pair counters allow.
        names = (
            "balice", "bbob",  # online
            "oalice", "ocarol",  # offline
            "falice", "fr1", "fr2",  # fan-out sender + 2 dedicated recipients
            "xalice",  # XFTP
        )
        print(f"[app_bench] registering {len(names)} identities", file=sys.stderr, flush=True)
        ids = {name: pq_identity.generate_pq_identity() for name in names}
        for name, ident in ids.items():
            _register(base, name, ident, net)

        print("[app_bench] direct_online", file=sys.stderr, flush=True)
        results["workloads"]["direct_online"] = _bench_direct_online(
            base, "balice", "bbob", ids["balice"], ids["bbob"], net, args.online_n
        )
        print("[app_bench] offline", file=sys.stderr, flush=True)
        results["workloads"]["offline"] = _bench_offline(
            base, "oalice", "ocarol", ids["oalice"], ids["ocarol"], net, args.offline_n
        )
        # Production IP send budget is 90/min (shared). online+offline ≈ 50;
        # fanout2 (30) + fanout4 (40) + ws (≤15) ≈ 85 after one window reset.
        print("[app_bench] pacing 61s for IP send budget", file=sys.stderr, flush=True)
        time.sleep(61.0)
        print("[app_bench] group_fanout_2", file=sys.stderr, flush=True)
        results["workloads"]["group_fanout_2"] = _bench_group_fanout(
            base,
            "falice",
            ids["falice"],
            [("fr1", ids["fr1"]), ("fr2", ids["fr2"])],
            net,
            args.fanout2_n,
        )
        print("[app_bench] group_fanout_4", file=sys.stderr, flush=True)
        results["workloads"]["group_fanout_4"] = _bench_group_fanout(
            base,
            "falice",
            ids["falice"],
            [
                ("bbob", ids["bbob"]),
                ("ocarol", ids["ocarol"]),
                ("fr1", ids["fr1"]),
                ("fr2", ids["fr2"]),
            ],
            net,
            args.fanout4_n,
        )
        print("[app_bench] outbox_persist", file=sys.stderr, flush=True)
        results["workloads"]["outbox_persist"] = _bench_outbox_persist(
            ids["balice"], [1, 8, 16, 32, 64]
        )

        xftp_sizes = [INLINE_THRESHOLD + 1]  # just over inline
        if do_10mib:
            xftp_sizes.append(10 * 1024 * 1024)
        print(f"[app_bench] xftp {xftp_sizes}", file=sys.stderr, flush=True)
        results["workloads"]["xftp"] = _bench_xftp(
            base, "xalice", ids["xalice"], net, xftp_sizes, args.xftp_repeats
        )
        # falice→ocarol already used ≤10 in fanout4; +ws_n stays under pair 40.
        print("[app_bench] ws", file=sys.stderr, flush=True)
        results["workloads"]["ws"] = _bench_ws_delivery(
            base, "falice", "ocarol", ids["falice"], ids["ocarol"], net, args.ws_n
        )
        results["rate_limit_note"] = (
            "Production limits retained: register 8/hour (exactly 8 accounts), "
            "IP send 90/min (61s pace after online+offline), pair 40/min. "
            "100MiB/1GiB/4GiB XFTP not run."
        )

        results["network"] = net.snapshot()
        results["resources"] = {
            "relay_peak_rss_kb": max(rss_samples) if rss_samples else None,
            "relay_rss_samples": len(rss_samples),
            "harness_ru_maxrss": _self_rss_bytes(),
            "harness_ru_maxrss_unit_note": "bytes on macOS; kilobytes on Linux",
        }
    except Exception as e:
        results["fatal_error"] = repr(e)
        print(f"[app_bench] fatal: {e!r}", file=sys.stderr, flush=True)
    finally:
        stop_rss.set()
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
        try:
            relay_err.flush()
            relay_err.close()
            with open(relay_err.name, "r", errors="replace") as ef:
                tail = ef.read()[-4000:]
            if results.get("fatal_error") or tail.strip():
                results["relay_stderr_tail"] = tail
            os.unlink(relay_err.name)
        except OSError:
            pass
        try:
            os.unlink(db.name)
        except OSError:
            pass

    text = json.dumps(results, indent=2)
    print(text)
    if args.out:
        out_path = args.out
        os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(text)
            f.write("\n")
    return 0 if "fatal_error" not in results else 1


if __name__ == "__main__":
    raise SystemExit(main())
