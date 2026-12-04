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


def _openssl_cli() -> dict:
    path = shutil.which("openssl")
    if not path:
        return {"present": False}
    try:
        out = subprocess.check_output([path, "version"], text=True, timeout=5).strip()
        groups = ""
        try:
            groups = subprocess.check_output(
                [path, "list", "-groups"],
                text=True,
                timeout=5,
                stderr=subprocess.DEVNULL,
            )
        except (subprocess.CalledProcessError, FileNotFoundError, OSError):
            groups = ""
        hybrid = [
            line.strip()
            for line in groups.splitlines()
            if "MLKEM" in line.upper() or "X25519MLKEM" in line.upper()
        ]
        return {
            "present": True,
            "path": path,
            "version": out,
            "hybrid_groups": hybrid,
            "list_groups_supported": bool(groups),
        }
    except Exception as e:  # noqa: BLE001
        return {"present": True, "path": path, "error": str(e)}


def main() -> int:
    ctx = ssl.create_default_context()
    report = {
        "python": sys.version.split()[0],
        "ssl_module": {
            "openssl_version": ssl.OPENSSL_VERSION,
            "openssl_version_number": getattr(ssl, "OPENSSL_VERSION_NUMBER", None),
            "has_tlso_1_3": hasattr(ssl, "PROTOCOL_TLS_CLIENT"),
            "default_verify_mode": int(ctx.verify_mode),
            "check_hostname_default": bool(ctx.check_hostname),
        },
        "cryptography_backend": _cryptography_openssl(),
        "openssl_cli": _openssl_cli(),
        "notes": [
            "Standalone openssl, Python ssl, and cryptography may differ.",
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
