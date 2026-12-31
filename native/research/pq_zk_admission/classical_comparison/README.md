# Classical issuance comparison

Only the offline research fixture may use this dependency. It is intentionally isolated from the operational admission policy, native build, and mobile apps. It cannot satisfy the PQ gate.

Use Node 22.13+ in a throwaway directory containing this folder and its sibling quota.mjs.

```sh
npm ci --ignore-scripts --no-audit --no-fund
node --test trial.test.mjs
```

The pinned Cloudflare library handles [RFC 9578](https://www.rfc-editor.org/rfc/rfc9578) VOPRF private issuance and verification. The client serializes the blinded request and proof-carrying response separately. The issuer spends an authorized credit before returning the response. A lost response can cost a credit. The verifier checks the configured key identifier and challenge, then records one nonce under an immediate transaction. Reopening must preserve spends. The challenge, eight credits, one issuer and one authoritative redemption store are fixed test assumptions. An independently copied store cannot coordinate a global spend limit.

Synthetic keys, names and contexts only. No sockets or live credentials. This compares functionality and serialized sizes. It provides no operational PQ credential, availability guarantee, anonymity proof, persistent key custody, proof of issuance honesty, economic bound or protection against operator correlation.
