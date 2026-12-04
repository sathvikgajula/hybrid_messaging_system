# PQ session feasibility (COR-12 / COR-13)

**Status:** isolated experiment only — **not** wired into GUI/CLI/relay.

This directory evaluates reviewed / maintained session-library candidates for
forward secrecy and post-compromise security. Operational messaging remains
`sealed-pq-v1` (stateless ML-KEM-768 + ML-DSA-65) until a reviewed integration
path is authorized.

See [`docs/SESSION_LIBRARY_EVAL.md`](../../docs/SESSION_LIBRARY_EVAL.md).

## Run (optional dependency)

```bash
python3 -m venv .venv-session
.venv-session/bin/pip install 'ratchetkit==3.0.0' 'cryptography>=45'
.venv-session/bin/python experiments/pq_session_feasibility/run_ratchetkit_feasibility.py
```

Harness fails closed if duplicate delivery does not raise `DuplicateMessage`.
Output categorizes functional / adversarial / persistence / not-established.
`CipherAlg.AES256` is AES-CTR + HMAC-SIV — **not** AES-256-GCM.
Private session blobs are never printed.

Do not add `ratchetkit` to production `requirements.txt` (AGPL-3.0-only;
see `docs/LICENSING_DECISION_PACKAGE.md`).
