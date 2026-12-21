# Sealed V3

Sealed is a self-hosted messaging preview for one-to-one text, audio and video. The native C++23 client uses post-quantum key establishment and signatures, encrypted local storage and a mailbox you operate. The private LAN preview uses local usernames and manually paired devices. It requires no cloud account, phone number or third-party calling service.

**Development preview.** Use disposable accounts on a trusted network. The protocol and implementation still need independent review. Live production messaging, group messaging and production media remain gated. The macOS LAN build and physical two-device calls need verification.

**[December 21 verification](docs/v3/HANDOVER_2026-12-21.md)** covers the candidate, parent CI, [call measurements](docs/MEDIA_QUALITY_ACCEPTANCE.md), [benchmarks](native/bench/2026-12-21/) and [open research](docs/v3/RESEARCH_2026-12-21.md). Physical call performance and independent security review remain outstanding.

**Linux volatile text preview.** [Build and pair two terminals](docs/VOLATILE_TERMINAL.md) with fresh identities and no application history. The same guide covers in-memory attachment recovery and the opt-in guardian and anchor policy. These library APIs are separate from the desktop client. Hardware isolation and quantum services remain open.

**v1.0-alpha · off-grid research.** Start with the [physical validation bench guide](docs/PHYSICAL_VALIDATION.md) for the two-radio setup, Linux build, TPM checks and display requirements. The [architecture checklist](docs/ARCHITECTURE.md#implementation-checklist) covers all six modules. The [Meshtastic veto drill](deploy/preview/PRIVATE_LAN.md#meshtastic-veto-drill) uses disposable identities over USB serial or BlueZ BLE. The committee and guardian tests run in a simulator, and the TPM tests use libtpms. Physical validation is pending. Keep real accounts and keys out of these research targets.

The [workspace benchmarks and research notes](docs/RESEARCH_REFERENCES.md#workspace-predictive-ui--proving-system-research-p1p3) cover local preview scoring and a 16-slot MPC simulation. Prediction stays disabled by default. Only certified state can authorize effects in the workspace demo.

## Try the desktop preview

Start at the repository root on an Apple Silicon Mac with Xcode command line tools and Homebrew. Building downloads dependencies. The build script checks the SQLCipher source archive, builds the client and services, runs selected tests and packages an ad hoc signed app.

```bash
brew install cmake pkgconf openssl@3 qt opus libnghttp2
bash deploy/preview/build_private_macos.sh
```

| Goal | Instructions |
| --- | --- |
| Test two disposable accounts on one Mac | Run `bash deploy/preview/run_preview_stack.sh --alice-bob` with headphones. The demo uses a shared development passphrase. |
| Create a local personal account | Follow the [single-Mac guide](deploy/preview/OWNER_LAUNCH.md). |
| Pair two Macs on a private network | Follow the [private LAN guide](deploy/preview/PRIVATE_LAN.md) on both devices. Compare public card hashes and safety numbers in person. |
| Stop the local services | Run `bash deploy/preview/run_preview_stack.sh --stop` with the same preview home. This preserves account data. |

## How it works

- **Identity and messages.** ML-DSA-65 credentials and ML-KEM-768 establish direct sessions. The [D2b protocol](docs/v3/D2B_PROTOCOL_SPEC.md) protects messages and authenticates delivery acknowledgments. A local handle is a label. Verify the paired identity separately.
- **Delivery.** The desktop uses a pinned HTTP/2 mailbox on loopback. The second Mac reaches it through an SSH tunnel. The mailbox can observe traffic timing, size and routing. Long outages and recovery after mailbox expiry still need testing.
- **Calls.** Direct messages carry call setup. SFrame protects Opus audio and fragmented video over UDP. The macOS Tauri preview targets 720p30 H.264 through VideoToolbox and retains a JPEG path. The Qt preview still uses JPEG. Media stays on loopback unless private LAN routes are configured. Each peer learns the other's network address. There is no public NAT traversal. See [media key retirement](docs/v3/MEDIA_RETIREMENT.md).
- **Storage.** SQLCipher protects local history. New call records omit the media secret before the first database write. This does not scrub old history or protect an unlocked, compromised endpoint.
- **Other platforms.** The repository includes iOS and Android clients and a shared native API. Desktop LAN instructions apply to macOS only.

## Build and test the native core

For a Linux or macOS build, install a C++23 toolchain, CMake 3.25 or later, OpenSSL 3.5 or later, pkg-config, libnghttp2 and Opus development files. Set `OPENSSL_ROOT_DIR` if OpenSSL is outside the standard search path.

```bash
mkdir -p build
curl --fail --location -o build/sqlcipher-4.21.0.tgz \
  https://api.github.com/repos/sqlcipher/sqlcipher/tarball/367f8d64f4252a7c1dd478a56ebe4b31c66b1867
bash native/tools/sqlcipher_amalgamation.sh build/sqlcipher-4.21.0.tgz build/vault-dep
cmake -S native -B build/native -DCMAKE_BUILD_TYPE=Release \
  -DSEALED_SQLCIPHER_DIR="$PWD/build/vault-dep" \
  -DSEALED_RESEARCH_MEDIA=ON -DBUILD_TESTING=ON
cmake --build build/native --parallel 2
ctest --test-dir build/native --output-on-failure --no-tests=error
```

The controlled service test exercises encrypted text, acknowledgments and call signaling through separate mailbox connections. The UDP test checks audio, video fragments, loss recovery, replay and tamper rejection on loopback. These tests do not exercise physical microphones, cameras or two-host playback.

## Engineering references

- [Implementation status](docs/v3/COMPLETION_LEDGER.md) and [independent review package](docs/v3/INDEPENDENT_REVIEW_PACKAGE.md)
- [Threat model](docs/v2/THREAT_MODEL.md), [security policy](SECURITY.md) and [release gates](docs/v2/RELEASE_GATE.md)
- [Formal verification scope](docs/v3/FORMAL_VERIFICATION_LOG.md) and [dependency assurance](docs/v3/SBOM_AND_DEPENDENCY_ASSURANCE.md)
- [Native build options](native/README.md) and [controlled deployment](deploy/controlled/README.md)
- [Archived Python V1 baseline](https://github.com/sathvikgajula/hybrid_messaging_system/tree/archive/v1-python-baseline) and [migration record](docs/v2/PYTHON_RETIREMENT_PARITY.md)
