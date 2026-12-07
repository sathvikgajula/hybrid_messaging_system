#!/usr/bin/env python3
"""Emit a minimal SPDX-ish JSON stub for native dependencies declared in-tree.

This is packaging evidence scaffolding for V2-14, not a complete CycloneDX/SPDX
document and not a shipping approval.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
COMPONENTS = [
    {
        "name": "OpenSSL",
        "version_constraint": ">=3.5",
        "purpose": "ML-KEM/ML-DSA EVP, TLS, AES-GCM, HKDF, Argon2id",
        "license": "Apache-2.0",
    },
    {
        "name": "SQLCipher Community",
        "version": "4.21.0",
        "ref": "367f8d64f4252a7c1dd478a56ebe4b31c66b1867",
        "purpose": "encrypted transactional vault (POSIX)",
        "license": "BSD-style (upstream LICENSE.md)",
    },
    {
        "name": "cisco/sframe",
        "status": "evaluated-not-pinned",
        "purpose": "preferred RFC 9605 media library candidate",
        "license": "BSD-2-Clause",
    },
]


def main() -> None:
    cmake = (ROOT / "native" / "CMakeLists.txt").read_bytes()
    doc = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "name": "sealed-native-dependency-stub",
        "documentNamespace": "https://example.invalid/sealed/native-sbom-stub",
        "creationInfo": {
            "createdBy": ["Tool: native/tools/sbom_stub.py"],
            "comment": "Development stub only; regenerate with a reviewed SBOM toolchain before release.",
        },
        "cmakeListsSha256": hashlib.sha256(cmake).hexdigest(),
        "packages": COMPONENTS,
    }
    out = ROOT / "native" / "bench" / "sbom-stub.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print(out)


if __name__ == "__main__":
    main()
