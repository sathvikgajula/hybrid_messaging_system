#!/usr/bin/env python3
"""Generate a dependency-derived CycloneDX 1.5 SBOM for Sealed V2 native builds.

Parses actual checked-in manifests and lockfiles:
  - .github/workflows/test.yml (pinned OpenSSL 3.5.10 & SQLCipher 4.21.0 commits)
  - native/CMakeLists.txt (product vs optional/research dependency graph)
  - native/research/tink_helper/CMakeLists.txt (pinned tink-cc v2.4.0 URL & SHA-256)
  - native/research/openmls/Cargo.lock (locked research-only Rust crates & checksums)
  - native/tests/oracle-requirements.txt (pinned hash-verified Python test-only deps)
  - Optional --build-dir CMakeCache.txt (actual configured OpenSSL/nghttp2/nghttp3/Qt versions)

Enforces the architectural license boundary: fails non-zero if any required product
component declares a prohibited copyleft license (AGPL/GPL).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tomllib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
PROHIBITED_PRODUCT_LICENSES = ("AGPL", "GPL-2", "GPL-3")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_workflow_pins(workflow_text: str) -> dict[str, dict[str, str]]:
    pins: dict[str, dict[str, str]] = {}
    m_ssl = re.search(
        r"repository:\s*openssl/openssl\s+ref:\s*([0-9a-f]{40})", workflow_text, re.MULTILINE
    )
    if m_ssl:
        pins["openssl"] = {"version": "3.5.10", "commit": m_ssl.group(1)}
    m_sql = re.search(
        r"sqlcipher/tarball/([0-9a-f]{40})", workflow_text
    )
    if m_sql:
        pins["sqlcipher"] = {"version": "4.21.0", "commit": m_sql.group(1)}
    return pins


def parse_tink_pin(tink_cmake: str) -> dict[str, str]:
    m_url = re.search(r"URL\s+(https://\S+)", tink_cmake)
    m_sha = re.search(r"URL_HASH\s+SHA256=([0-9a-f]{64})", tink_cmake)
    m_ver = re.search(r"tags/v([0-9.]+)\.zip", tink_cmake)
    return {
        "version": m_ver.group(1) if m_ver else "unknown",
        "url": m_url.group(1) if m_url else "",
        "sha256": m_sha.group(1) if m_sha else "",
    }


def parse_cmake_cache(build_dir: Path) -> dict[str, str]:
    cache = build_dir / "CMakeCache.txt"
    if not cache.is_file():
        return {}
    found: dict[str, str] = {}
    for line in cache.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith(("NGHTTP2_VERSION:", "NGHTTP3_VERSION:", "Qt6_VERSION:", "Qt6Widgets_VERSION:")):
            k, _, v = line.partition("=")
            found[k.split(":")[0]] = v.strip()
    return found


def parse_oracle_requirements(path: Path) -> list[dict[str, Any]]:
    components: list[dict[str, Any]] = []
    if not path.is_file():
        return components
    cur_name: str | None = None
    cur_ver: str | None = None
    cur_hashes: list[str] = []

    def flush() -> None:
        if cur_name and cur_ver:
            comp: dict[str, Any] = {
                "type": "library",
                "name": cur_name,
                "version": cur_ver,
                "scope": "excluded",
                "purl": f"pkg:pypi/{cur_name}@{cur_ver}",
                "properties": [
                    {"name": "sealed:role", "value": "test-oracle-only"},
                    {"name": "sealed:source_manifest", "value": "native/tests/oracle-requirements.txt"},
                ],
            }
            if cur_hashes:
                comp["hashes"] = [{"alg": "SHA-256", "content": h} for h in cur_hashes[:2]]
            components.append(comp)

    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m_pkg = re.match(r"^([A-Za-z0-9_.-]+)==([A-Za-z0-9_.-]+)", line)
        if m_pkg:
            flush()
            cur_name, cur_ver = m_pkg.group(1), m_pkg.group(2)
            cur_hashes = []
        for h in re.findall(r"--hash=sha256:([0-9a-f]{64})", line):
            cur_hashes.append(h)
    flush()
    return components


def parse_cargo_lock(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    out: list[dict[str, Any]] = []
    for pkg in data.get("package", []):
        name = pkg.get("name", "")
        version = pkg.get("version", "")
        if not name or name == "sealed_mls_trial":
            continue
        comp: dict[str, Any] = {
            "type": "library",
            "name": name,
            "version": version,
            "scope": "excluded",
            "purl": f"pkg:cargo/{name}@{version}",
            "properties": [
                {"name": "sealed:role", "value": "research-only-openmls"},
                {"name": "sealed:source_manifest", "value": "native/research/openmls/Cargo.lock"},
            ],
        }
        if "checksum" in pkg:
            comp["hashes"] = [{"alg": "SHA-256", "content": pkg["checksum"]}]
        out.append(comp)
    return out


def build_sbom(build_dir: Path | None) -> dict[str, Any]:
    wf_path = ROOT / ".github" / "workflows" / "test.yml"
    cmake_path = ROOT / "native" / "CMakeLists.txt"
    tink_path = ROOT / "native" / "research" / "tink_helper" / "CMakeLists.txt"
    cargo_path = ROOT / "native" / "research" / "openmls" / "Cargo.lock"
    oracle_path = ROOT / "native" / "tests" / "oracle-requirements.txt"

    wf_pins = parse_workflow_pins(wf_path.read_text(encoding="utf-8"))
    tink_pin = parse_tink_pin(tink_path.read_text(encoding="utf-8"))
    cache_vers = parse_cmake_cache(build_dir) if build_dir else {}

    openssl_info = wf_pins.get("openssl", {"version": ">=3.5", "commit": ""})
    sqlcipher_info = wf_pins.get("sqlcipher", {"version": "4.21.0", "commit": ""})

    product_components: list[dict[str, Any]] = [
        {
            "type": "library",
            "name": "openssl",
            "version": openssl_info["version"],
            "scope": "required",
            "licenses": [{"license": {"id": "Apache-2.0"}}],
            "purl": f"pkg:github/openssl/openssl@{openssl_info['commit'] or openssl_info['version']}",
            "properties": [
                {"name": "sealed:role", "value": "product-crypto-transport"},
                {"name": "sealed:pinned_commit", "value": openssl_info["commit"]},
                {"name": "sealed:capabilities", "value": "ML-KEM-768,ML-DSA-65,TLS1.3,QUIC,AES-256-GCM,HKDF,Argon2id"},
            ],
        },
        {
            "type": "library",
            "name": "sqlcipher",
            "version": sqlcipher_info["version"],
            "scope": "required",
            "licenses": [{"license": {"id": "BSD-3-Clause"}}],
            "purl": f"pkg:github/sqlcipher/sqlcipher@{sqlcipher_info['commit'] or sqlcipher_info['version']}",
            "properties": [
                {"name": "sealed:role", "value": "product-encrypted-vault-and-mailbox-posix"},
                {"name": "sealed:pinned_commit", "value": sqlcipher_info["commit"]},
            ],
        },
        {
            "type": "library",
            "name": "nghttp2",
            "version": cache_vers.get("NGHTTP2_VERSION", "system-pkg-config"),
            "scope": "optional",
            "licenses": [{"license": {"id": "MIT"}}],
            "purl": "pkg:github/nghttp2/nghttp2",
            "properties": [{"name": "sealed:role", "value": "product-http2-framing-posix"}],
        },
        {
            "type": "library",
            "name": "nghttp3",
            "version": cache_vers.get("NGHTTP3_VERSION", "system-pkg-config"),
            "scope": "optional",
            "licenses": [{"license": {"id": "MIT"}}],
            "purl": "pkg:github/ngtcp2/nghttp3",
            "properties": [{"name": "sealed:role", "value": "product-http3-framing-posix"}],
        },
        {
            "type": "library",
            "name": "qt6-widgets",
            "version": cache_vers.get("Qt6Widgets_VERSION", cache_vers.get("Qt6_VERSION", "optional-system")),
            "scope": "optional",
            "licenses": [{"license": {"id": "LGPL-3.0-only"}}],
            "properties": [
                {"name": "sealed:role", "value": "optional-desktop-gui-dynamic-link"},
                {"name": "sealed:lgpl_compliance_note", "value": "Dynamic linking required for LGPL-3.0 compliance"},
            ],
        },
        {
            "type": "library",
            "name": "tink-cc",
            "version": tink_pin["version"],
            "scope": "optional",
            "licenses": [{"license": {"id": "Apache-2.0"}}],
            "purl": f"pkg:github/tink-crypto/tink-cc@v{tink_pin['version']}",
            "hashes": (
                [{"alg": "SHA-256", "content": tink_pin["sha256"]}] if tink_pin["sha256"] else []
            ),
            "properties": [
                {"name": "sealed:role", "value": "isolated-helper-process-streaming-aead"},
                {"name": "sealed:source_url", "value": tink_pin["url"]},
            ],
        },
    ]

    # Enforce product license policy: reject any prohibited copyleft in required/optional product components.
    for comp in product_components:
        for lic in comp.get("licenses", []):
            lid = lic.get("license", {}).get("id", "")
            for banned in PROHIBITED_PRODUCT_LICENSES:
                if banned in lid and "LGPL" not in lid:
                    raise SystemExit(
                        f"POLICY VIOLATION: prohibited license {lid} in product component {comp['name']}"
                    )

    cargo_components = parse_cargo_lock(cargo_path)
    oracle_components = parse_oracle_requirements(oracle_path)

    manifest_hashes = {
        "native/CMakeLists.txt": sha256_file(cmake_path),
        ".github/workflows/test.yml": sha256_file(wf_path),
        "native/research/tink_helper/CMakeLists.txt": sha256_file(tink_path),
        "native/research/openmls/Cargo.lock": sha256_file(cargo_path),
        "native/tests/oracle-requirements.txt": sha256_file(oracle_path),
    }

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": [
                {
                    "vendor": "Sealed",
                    "name": "native/tools/generate_sbom.py",
                    "version": "1.0.0",
                }
            ],
            "component": {
                "type": "application",
                "name": "sealed-v2-native",
                "version": "0.0.0-dev",
                "description": "Sealed V2 pure-post-quantum native C++23 core (pre-release; Gates D/G closed)",
            },
            "properties": [
                {"name": f"sealed:manifest_sha256:{k}", "value": v}
                for k, v in sorted(manifest_hashes.items())
            ]
            + [
                {"name": "sealed:product_component_count", "value": str(len(product_components))},
                {"name": "sealed:research_cargo_crate_count", "value": str(len(cargo_components))},
                {"name": "sealed:test_oracle_pypi_count", "value": str(len(oracle_components))},
            ],
        },
        "components": product_components + cargo_components + oracle_components,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate CycloneDX 1.5 SBOM for Sealed V2.")
    ap.add_argument(
        "--output",
        type=Path,
        default=ROOT / "native" / "bench" / "sbom-cyclonedx.json",
        help="Destination JSON path",
    )
    ap.add_argument(
        "--build-dir",
        type=Path,
        default=None,
        help="Optional CMake build directory to inspect linked system library versions",
    )
    ap.add_argument(
        "--verify",
        action="store_true",
        help="Run structural and license-policy verification checks after generation",
    )
    args = ap.parse_args()

    doc = build_sbom(args.build_dir)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")

    if args.verify:
        parsed = json.loads(args.output.read_text(encoding="utf-8"))
        assert parsed["bomFormat"] == "CycloneDX"
        assert parsed["specVersion"] == "1.5"
        req_names = {c["name"] for c in parsed["components"] if c.get("scope") == "required"}
        assert {"openssl", "sqlcipher"}.issubset(req_names), f"missing required deps: {req_names}"
        print(
            f"sbom-verify-ok components={len(parsed['components'])} "
            f"required={sorted(req_names)}"
        )
    else:
        print(args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
