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

`sealed-files` seals multi-segment objects and 3-of-5 authenticated shards
(development streaming profile pending Tink). See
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

From the repository root, with CMake ≥3.25, a C++23 compiler, OpenSSL ≥3.5
development headers/library and the existing PQ-capable Python environment:

```sh
cmake -S native -B build/native -DCMAKE_BUILD_TYPE=Release \
  -DPython3_EXECUTABLE="$PWD/.venv-pqc/bin/python"
cmake --build build/native
ctest --test-dir build/native --output-on-failure --no-tests=error
```

On macOS, if CMake picks the wrong library, add
`-DOPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"` to the configure command.
The OpenSSL CLI on `PATH` is not evidence about the linked library.
For the standalone inventory executable, configure with `-DBUILD_TESTING=OFF`
instead of the Python argument, then run `build/native/sealed-provider-check`.

The interoperability CTest is a cross-runtime test, not just an algorithm name check:
Python generates fresh keys and a context-bound signature. C++ verifies that
signature, encapsulates to the Python public key, and uses HKDF and GCM to
produce a single synthetic authenticated sample. Python decapsulates and opens
it. In reverse, C++ creates ephemeral keys and signs; Python verifies,
encapsulates and seals; C++ decapsulates and authenticates the result.
Wrong message/context, altered signature, wrong AAD, truncated/trailing
fixture data, and an unavailable provider are rejection cases. The fixture
passes only public inputs and ciphertext over pipes; it does not persist keys.
This tests agreement across API bindings, not independent validation of the
underlying algorithms. No fixture format is a messaging wire format.

`-DSEALED_TEST_PYTHON=OFF` runs native tests without finding Python;
`-DBUILD_TESTING=OFF` omits all fixtures. `-DSEALED_BENCHMARK=ON` builds
`sealed-primitive-bench` (CSV on stdout, linked library on stderr).
Use `-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer`
for a separate Debug build with a supported Clang toolchain.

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
  No importer, live data migration, or deployment is included here.
