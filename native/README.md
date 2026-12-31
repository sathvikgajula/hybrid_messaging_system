# Sealed native: C++23 primitive provider

`sealed-provider-check` answers one question about a candidate native runtime:
can its configured OpenSSL provider supply ML-KEM-768, ML-DSA-65, AES-256-GCM
and HKDF with SHA-384? It returns nonzero if any lookup fails. It needs no
Python, opens no sockets, and does not read Sealed identities or application
state. OpenSSL is being exercised here as a native provider, not selected as a
session protocol.

`sealed-transport` configures fail-closed pure-PQ TLS 1.3 contexts (MLKEM768 +
mldsa65, 0-RTT off, pinned ML-DSA trust). The `pure-pq-transport` CTest uses
memory BIOs only; see [`docs/v2/TRANSPORT_GATE.md`](../docs/v2/TRANSPORT_GATE.md).
It is not a public listener or messaging transport.

`sealed-mailbox` is a development-only opaque mailbox with provisioned node
identities, expiring capabilities, durable receipts and quotas. See
[`docs/v2/MAILBOX_HARNESS.md`](../docs/v2/MAILBOX_HARNESS.md). No sockets.

`sealed-streaming-files` seals multi-segment objects and 3-of-5 authenticated shards
(a separate optional helper tests Tink interoperability). See
[`docs/v2/FILES_GATE.md`](../docs/v2/FILES_GATE.md).

`sealed-crypto` is a reusable local primitive library (`sealed/crypto.hpp`).
KEM and signing keys have separate private/public handle types. It accepts raw
1184/1952-byte public keys and **seeds only** (64-byte `d || z` for ML-KEM,
32-byte `xi` for ML-DSA); expanded private keys and DER are not seed encodings.
Export fails if provider policy did not retain the seed. Signing uses standardized
ML-DSA with a required 1–255 byte context. KEM ciphertext is exactly 1088 bytes:
an altered same-length ciphertext normally decapsulates to another secret, not
an error. Neither a shared secret nor a valid signature authenticates a session.

GCM uses a 32-byte key, caller-supplied **unique per-key** 12-byte nonce and
16-byte tag. The caller must implement nonce allocation in its reviewed
protocol. A failed open cannot write into caller memory. Single-call inputs
are bounded at 16 MiB (not a file format); HKDF requires nonempty IKM,
1–1024 bytes of application context and 1–12240 bytes of output. Zero-length
AAD and plaintext are supported. Secret buffers are move-only, with best-effort
cleansing; callers own the lifetime and exposure of their input spans. No
guarantee about OS swap, crash dumps, provider temporaries or physical erasure.

## Build and verify

From the repository root, use CMake 3.25 or later, a C++23 compiler and OpenSSL 3.5 or later with the required provider, development headers and libraries. Use a new build directory for each profile.

```sh
cmake -S native -B build/native -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build build/native
ctest --test-dir build/native --output-on-failure --no-tests=error
```

Optional targets depend on what CMake actually detects. For the SQLCipher client, HTTP/2, HTTP/3, Qt, Opus, sanitizer and isolated research configurations, use the [December 29 commands](bench/2026-12-29/README.md). Confirm the component matrix and enumerate tests with `ctest --test-dir build/native -N`. A minimal configuration cannot qualify omitted components.

On macOS, select the intended dependency prefix with `-DOPENSSL_ROOT_DIR="$OPENSSL_PREFIX"`. Check the linked provider with `build/native/sealed-provider-check`. Setting `-DBUILD_TESTING=OFF` omits the test fixtures. `-DSEALED_BENCHMARK=ON` builds the primitive latency sampler. Use a separate directory for sanitizers.

The active verification path uses `native-primitives`, `standards-kat-verification`, `provider-refusal` and `native-profile-wire`. Inspect the [archival parity record](../docs/v2/PYTHON_RETIREMENT_PARITY.md) for the retired cross-runtime oracle. No active build, test or runtime needs a Python environment.

Known-answer provenance: NIST [ML-KEM keyGen](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-keyGen-FIPS203)
and [ML-DSA keyGen](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-keyGen-FIPS204),
`internalProjection.json`, group 2 case 26 in each. Tests compare SHA-384
commitments of the complete public answers. Optional test-only probes use
[RFC 8452 C.2](https://www.rfc-editor.org/rfc/rfc8452#appendix-C.2)
and [RFC 9106 §5.3](https://www.rfc-editor.org/rfc/rfc9106#section-5.3);
unavailable optional algorithms report a skip, incorrect answers fail. GCM-SIV
is one-shot, not a streaming file cipher. Argon2id additionally exercises
64 MiB/t3/four lanes; this is not a calibrated vault implementation.

Native CI targets OpenSSL 3.5.10 ([upstream release and Apache-2.0 source](https://github.com/openssl/openssl/releases/tag/openssl-3.5.10)),
exact source commit `938b2b47eb2a7c2d12fd0f23aa14b560249883ca`; no system
libcrypto fallback in those builds. CI actions use commit IDs and the test-only
Python oracle uses hashed wheels. Hosted runner OS images and toolchains can
still change; this is not release provenance, independent validation or a FIPS
140 certificate. System libraries for local development require separate patch
maintenance. Review exact versions again before distribution.

## Architecture boundaries

- **V1 and V2 are separate.** Only tests import the Python primitive backend.
  There is no native V1 envelope reader, downgrade negotiation, or runtime
  bridge. Existing V1 storage, test vectors, and crash tests stay in place.
- **Primitives are not sessions.** Provider availability says nothing about
  peer verification, forward secrecy, post-compromise recovery, or media
  protection. No session or media protocol is activated by this build.
- **Relay and client guarantees need distinct evidence.** The V1 tests for
  durable acceptance, replay, acknowledgements, key rotation, and resumable
  transfers are behavioral references, not proof of those properties in C++.
  There is no native relay yet; topology, metadata exposure and capacity
  must be evaluated for the selected design.
- **Migration is offline, not a connection mode.** A future importer must
  distinguish historical data from active keys and session state. Historical
  trust records are not proof that a new V2 identity is the same peer.
  No importer, live data migration, or deployment is included here.CI actions use commit IDs. Hosted runner images and toolchains can still change. Review exact versions again before distribution. Development evidence does not confer release provenance or FIPS module validation.

## Architecture boundaries

- V1 is archived. Keep historical records separate from active identities, ratchets, pins and operations. The [history-only importer](../docs/v2/IDENTITY_GATE.md#history-import-and-local-trust) does not authorize live migration.
- The provider inventory measures algorithm availability. Peer verification, recovery, forward secrecy, calls and production activation have separate gates.
- The [controlled services](../deploy/controlled/README.md) expose the read-only public directory snapshot and separate mailbox endpoints on controlled links. Keep the offline authority separate. The standalone mailbox storage library has no network listener.
- See the [acceptance ledger](../docs/v3/COMPLETION_LEDGER.md) for current test results, evidence limits and external dependencies.
