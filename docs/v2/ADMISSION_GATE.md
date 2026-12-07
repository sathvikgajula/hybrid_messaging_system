# Controlled network and permissionless admission (V2-13)

## Controlled development network (this package)

`sealed-network` publishes **explicitly provisioned** node descriptors signed with ML-DSA-65. Node IDs are SHA-256 of verify keys. Roles (mailbox/relay/storage/witness/sfu), validity windows and per-node quotas are directory-authoritative. Revocation hides nodes from lookup and authorization. `AdmissionPolicy.permissionless` is **false**; anonymous admission is refused.

This is the independently operable multi-operator scaffolding for synthetic interoperability networks. It is **not** a public permissionless network.

## Protocol candidates (evaluation, not activation)

| Candidate | Role | Status |
|---|---|---|
| Outfox PQ layered mixnet | Multi-hop privacy for messaging | Research/compatibility gate — no maintained Sealed integration; do not invent a layered packet format |
| OHTTP (RFC 9458) | Privacy-separated requests | Compatible transport candidate only with pure-PQ HPKE; exact PQ HPKE stack still conditional |
| MASQUE CONNECT-UDP (RFC 9298) + HTTP/3 | Tunneling | Transport candidate; not automatic anonymity |
| PQ blind signatures / PQ-RLN | Permissionless admission / Sybil resistance | **Blocked** — no reviewed production-ready construction authorized for Sealed; classical Groth16 is not a PQ claim |

## Release blocker

Public permissionless release still requires reviewed PQ-compatible anonymous authorization, issuer/admission trust, Sybil resistance, distributed double-spend/quota consistency, bootstrap/revocation and economics. Until then, keep development networks provisioned and capability-scoped ([MAILBOX_HARNESS](MAILBOX_HARNESS.md)).

Keep [V2-13](https://github.com/sathvikgajula/hybrid_messaging_system/issues/81), [COR-50](https://github.com/sathvikgajula/hybrid_messaging_system/issues/50) and [COR-51](https://github.com/sathvikgajula/hybrid_messaging_system/issues/51) open until applicable acceptance is met. Do not misrepresent this harness as permissionless infrastructure.
