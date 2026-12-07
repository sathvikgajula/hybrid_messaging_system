# Sealed native: first C++23 component

`sealed-provider-check` answers one question about a candidate native runtime:
can its configured OpenSSL provider supply ML-KEM-768, ML-DSA-65, AES-256-GCM
and HKDF with SHA-384? It returns nonzero if any lookup fails. It needs no
Python, opens no sockets, and does not read Sealed identities or application
state. OpenSSL is being exercised here as a native provider, not selected as a
session protocol or a transport.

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

The second CTest is a cross-runtime test, not just an algorithm name check:
Python generates fresh keys and a context-bound signature. C++ verifies that
signature, encapsulates to the Python public key, and uses HKDF and GCM to
produce a single synthetic authenticated sample. Python decapsulates and opens
it. Wrong message/context, altered signature, wrong AAD, truncated/trailing
fixture data, and an unavailable provider are rejection cases. The fixture
passes only public inputs and ciphertext over pipes; it does not persist keys.
This tests agreement across API bindings, not independent validation of the
underlying algorithms. No fixture format is a messaging wire format.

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
