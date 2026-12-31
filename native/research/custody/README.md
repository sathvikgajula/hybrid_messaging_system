# Synthetic custody trials

Run `bash native/research/custody/trial.sh` only on a disposable Ubuntu Actions worker without host TPM nodes. The script enters a private loopback network and private mount namespace, then drops privileges before provisioning the software tokens. A fresh 192 MiB tmpfs mounted at /tmp with noswap contains the test state and helper. This preserves the packaged Ubuntu swtpm lock policy. The mount disappears when the namespace exits. It expects installed swtpm, tpm2-tools and its swtpm TCTI, OpenSC, libtpm2-pkcs11, SoftHSM with headers, a C++20 compiler and JDK 17+. Check the PKCS#11 login and reopen separately from the software TPM NV counter and SoftHSM encryption. The test requires refusal after the counter advances and a positive reopen following a mismatched-AAD refusal.

For the independent MLS trial, build the [isolated adapters](../../bench/2026-12-30-interop/README.md) first. Point the following variables at a disposable software module and the two test executables. Never point this fixture at a real user token or TPM. It initializes a fresh software slot in a dedicated directory.

```sh
export SOFTHSM_INCLUDE=/usr/include/softhsm
export SOFTHSM_MODULE=/usr/lib/softhsm/libsofthsm2.so
bash native/research/custody/reciprocal.sh "$interop_executable" "$adapter_test_executable"
```

On the local Mac, SoftHSM 2.7.0 was compiled from the upstream source archive (SHA-256 `be14a5820ec457eac5154462ffae51ba5d8a643f6760514d4b4b83a77be91573`) against Homebrew OpenSSL 3. The upstream libtool bundle did not resolve MutexFactory. The local test linked the same five lib objects and complete convenience archive as a dynamic library. The Java PKCS#11 bridge also failed during the local provider trial. The committed helper uses the Cryptoki C interface for all key operations. A local software version substitution exercised the record driver separately. Only swtpm evidence can count for the NV test.

The provider uses token-generated, nonextractable, noncopyable AES-256 keys. The isolated process verifies policy attributes on every open and authenticates the version or role binding. The wrapping key never crosses the interface. In the optional reciprocal test the provider mints a separate data key, delivers a sealed capsule to the supervisor, and opens it directly into the selected worker pipe on request. The administrator keeps one key within the test. The reference path resolves each committed record before retiring the losing key. A fresh provider process confirms that no secret objects remain at clean termination.

Logical deletion does not establish physical erasure. Worker data keys and decrypted group state still enter memory. The supervisor, its launch authority, the disposable software module, its process environment and the local operating system are trusted. Separately advancing an NV counter does not establish atomic publication of MLS storage and hardware state. No cross-host, physical TPM, Secure Enclave, StrongBox, attestation-chain or independent review claim follows.

For optional timing, append `--measure` to the reciprocal command above. It uses Node to perform one warmup per path and 20 pairs in alternating order using the same disposable slot. Empty-token checks bracket every timed invocation. The output includes a CSV section from `pair,position,mode,wall_ns` through pair 20. To check a recorded sample, use `node native/research/custody/summarize.mjs native/bench/2026-12-31-qualification/paired.csv`. Order statistics use the two central values for the median and nearest rank for p95.
