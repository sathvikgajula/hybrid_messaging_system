#!/usr/bin/env python3
"""COR-15: inventory local TLS stack capabilities (no production deploy).

Reports Python ssl, cryptography OpenSSL, system openssl CLI, and optional
Homebrew OpenSSL ≥3.5 paths that list X25519MLKEM768.

Does not disable certificate verification. Does not modify live infra.
"""
from __future__ import annotations

import json
import os
import shutil
import ssl
import subprocess
import sys
from pathlib import Path


def _cryptography_openssl() -> dict:
    try:
        from cryptography.hazmat.backends.openssl.backend import backend

        return {
            "openssl_version_text": backend.openssl_version_text(),
            "openssl_version_number": backend.openssl_version_number(),
        }
    except Exception as e:  # noqa: BLE001 — probe
        return {"error": str(e)}


def _try_openssl_list(path: str, args: list[str]) -> tuple[bool, str]:
    try:
        out = subprocess.check_output(
            [path, *args],
            text=True,
            timeout=5,
            stderr=subprocess.DEVNULL,
        )
        return True, out
    except (subprocess.CalledProcessError, FileNotFoundError, OSError):
        return False, ""


def _probe_openssl_binary(path: str | None) -> dict:
    if not path or not Path(path).exists():
        return {"present": False, "path": path}
    try:
        out = subprocess.check_output([path, "version"], text=True, timeout=5).strip()
    except Exception as e:  # noqa: BLE001
        return {"present": True, "path": path, "error": str(e)}

    attempts = [
        ["list", "-tls-groups"],
        ["list", "-all-tls-groups"],
        ["list", "-groups"],
    ]
    groups = ""
    listing_cmd = None
    listing_supported = False
    for args in attempts:
        ok, text = _try_openssl_list(path, args)
        if ok:
            listing_supported = True
            listing_cmd = " ".join([path, *args])
            groups = text
            break

    hybrid = [
        token
        for token in groups.replace("\n", ":").split(":")
        if "MLKEM" in token.upper() or "X25519MLKEM" in token.upper()
    ]
    # Also catch line-oriented listings
    if not hybrid:
        hybrid = [
            line.strip()
            for line in groups.splitlines()
            if "MLKEM" in line.upper() or "X25519MLKEM" in line.upper()
        ]

    return {
        "present": True,
        "path": path,
        "version": out,
        "listing_command": listing_cmd,
        "list_groups_supported": listing_supported,
        "hybrid_groups": hybrid,
        "has_x25519mlkem768": any(
            "X25519MLKEM768" in g.upper().replace("-", "") for g in hybrid
        )
        or ("X25519MLKEM768" in groups.upper()),
        "note": (
            None
            if listing_supported
            else "No supported openssl TLS-group listing command; "
            "absence of listed hybrid groups is inconclusive for this CLI."
        ),
    }


def _openssl_candidates() -> list[str]:
    found: list[str] = []
    env = os.environ.get("OPENSSL_BIN")
    if env:
        found.append(env)
    which = shutil.which("openssl")
    if which:
        found.append(which)
    for p in (
        "/opt/homebrew/opt/openssl@3.6/bin/openssl",
        "/opt/homebrew/opt/openssl@3.5/bin/openssl",
        "/usr/local/opt/openssl@3.6/bin/openssl",
        "/usr/local/opt/openssl@3.5/bin/openssl",
    ):
        found.append(p)
    # de-dupe preserving order
    seen: set[str] = set()
    out: list[str] = []
    for p in found:
        if p and p not in seen:
            seen.add(p)
            out.append(p)
    return out


def _caddy_info() -> dict:
    path = shutil.which("caddy")
    if not path:
        return {"present": False}
    try:
        ver = subprocess.check_output(
            [path, "version"], text=True, timeout=5
        ).strip()
    except Exception as e:  # noqa: BLE001
        return {"present": True, "path": path, "error": str(e)}
    # Cheap capability signal from binary strings (no claim of negotiation).
    has_hybrid_string = False
    try:
        strings = subprocess.check_output(
            ["strings", path], text=True, errors="ignore", timeout=30
        )
        has_hybrid_string = "X25519MLKEM768" in strings or "x25519mlkem768" in strings
    except Exception:  # noqa: BLE001
        has_hybrid_string = False
    return {
        "present": True,
        "path": path,
        "version": ver,
        "binary_mentions_x25519mlkem768": has_hybrid_string,
    }


def main() -> int:
    ctx = ssl.create_default_context()
    openssl_probes = [_probe_openssl_binary(p) for p in _openssl_candidates()]
    brew_hybrid = next(
        (
            p
            for p in openssl_probes
            if p.get("present") and p.get("has_x25519mlkem768")
        ),
        None,
    )
    report = {
        "python": sys.version.split()[0],
        "executable": sys.executable,
        "ssl_module": {
            "openssl_version": ssl.OPENSSL_VERSION,
            "openssl_version_number": getattr(ssl, "OPENSSL_VERSION_NUMBER", None),
            "has_tlsv1_3": bool(getattr(ssl, "HAS_TLSv1_3", False)),
            "default_verify_mode": int(ctx.verify_mode),
            "check_hostname_default": bool(ctx.check_hostname),
            "has_set_groups": hasattr(ctx, "set_groups"),
        },
        "cryptography_backend": _cryptography_openssl(),
        "openssl_cli_system": _probe_openssl_binary(shutil.which("openssl")),
        "openssl_cli_candidates": openssl_probes,
        "preferred_openssl35_plus": brew_hybrid,
        "caddy": _caddy_info(),
        "docker_present": bool(shutil.which("docker")),
        "notes": [
            "Standalone openssl, Python ssl, and cryptography may differ.",
            "A venv does not change the interpreter's compiled TLS backend "
            "unless the venv's base interpreter was built against OpenSSL ≥3.5 "
            "(see scripts/ensure_cor15_app_python.sh → .venv-cor15-app).",
            "Caddy/Go TLS must be probed with scripts/run_tls_staging_harness.sh.",
            "Hybrid PQ key establishment ≠ PQ certificate authentication.",
            "No production configuration was changed by this script.",
        ],
        "intended_hybrid_group": "X25519MLKEM768",
        "application_negotiation_verified": False,
        "app_python_helper": "scripts/ensure_cor15_app_python.sh",
        "staging_harness": "scripts/run_tls_staging_harness.sh",
    }
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
