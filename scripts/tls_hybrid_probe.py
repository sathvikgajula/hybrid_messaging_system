#!/usr/bin/env python3
"""COR-15: inventory local TLS stack capabilities (no production deploy).

Reports Python ssl, cryptography OpenSSL, and optional openssl CLI versions.
Does not disable certificate verification. Does not modify live infra.
"""
from __future__ import annotations

import json
import shutil
import ssl
import subprocess
import sys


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


def _openssl_cli() -> dict:
    path = shutil.which("openssl")
    if not path:
        return {"present": False}
    try:
        out = subprocess.check_output([path, "version"], text=True, timeout=5).strip()
    except Exception as e:  # noqa: BLE001
        return {"present": True, "path": path, "error": str(e)}

    # Prefer modern OpenSSL group listing; fall back; record unsupported explicitly.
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
    if not listing_supported:
        listing_cmd = None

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
        "note": (
            None
            if listing_supported
            else "No supported openssl TLS-group listing command; "
            "absence of listed hybrid groups is inconclusive for this CLI."
        ),
    }


def main() -> int:
    ctx = ssl.create_default_context()
    report = {
        "python": sys.version.split()[0],
        "ssl_module": {
            "openssl_version": ssl.OPENSSL_VERSION,
            "openssl_version_number": getattr(ssl, "OPENSSL_VERSION_NUMBER", None),
            "has_tlsv1_3": bool(getattr(ssl, "HAS_TLSv1_3", False)),
            "default_verify_mode": int(ctx.verify_mode),
            "check_hostname_default": bool(ctx.check_hostname),
        },
        "cryptography_backend": _cryptography_openssl(),
        "openssl_cli": _openssl_cli(),
        "notes": [
            "Standalone openssl, Python ssl, and cryptography may differ.",
            "A venv does not change the interpreter's compiled TLS backend.",
            "Caddy/Go TLS must be probed separately against a controlled staging endpoint.",
            "Hybrid PQ key establishment ≠ PQ certificate authentication.",
            "No production configuration was changed by this script.",
        ],
        "intended_hybrid_group": "X25519MLKEM768",
        "application_negotiation_verified": False,
    }
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
