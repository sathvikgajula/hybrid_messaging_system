# System and release acceptance (V2-14)

Checklist for independently executable verification. Items marked **done** have integrated evidence on main; others remain open. No production activation while gates D/G, permissionless admission, H2/H3 app framing, Tink/4 GiB files, or independent review remain unmet.

| Area | Status | Notes |
|---|---|---|
| NIST/provider vectors + refusal | done | V2-01 |
| Vault crash/reopen | done | V2-02 |
| Framing fuzz (local) | done | V2-03 |
| ASan/UBSan native (Linux CI) | done | workflow sanitizer job |
| Pure-PQ TLS policy tests | partial | tickets/SPKI/cipher + multi-stream TCP H2 (`nghttp2`) + multi-stream UDP H3 (`nghttp3`/QUIC); WAN soak & directory rotation open |
| Controlled multi-node directory | done | V2-13 harness |
| SFrame primitive tests | partial | research only |
| SBOM generation | in progress | `native/tools/sbom_stub.py` |
| Cross-platform packaging | open | |
| Independent crypto/systems review | open | must not be claimed until performed |
| Formal models of selected protocols | open | |
| Public deployment | forbidden without owner authorization | |

Related issue: #82. Acceptance remains outstanding.
