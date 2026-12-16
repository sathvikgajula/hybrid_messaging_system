# Volatile sessions and recovery

This is a development profile for disposable conversations. Three features have separate entry points. Only the first is an interactive application. The normal desktop and mobile clients retain their existing storage and call behavior.

## Start a conversation

Use a trusted Linux host with CMake 3.25+, a C++23 compiler and OpenSSL 3.5+. Use a non-instrumented build. Disable terminal recording, persistent scrollback, host hibernation and crash collection on the test machines. Check the locked memory allowance with `ulimit -l`. The entire executable, its libraries, stack and heap need to fit, including future allocations. Run as an ordinary user.

```sh
cmake -S native -B build/volatile -DCMAKE_BUILD_TYPE=Release -DSEALED_HTTP2=OFF -DSEALED_HTTP3=OFF
cmake --build build/volatile --target sealed-volatile-terminal
build/volatile/sealed-volatile-terminal listen 40771
```

In a second interactive terminal run the following command.

```sh
build/volatile/sealed-volatile-terminal connect 40771
```

Both sockets use IPv4 loopback. For a private two-host preview, the connecting host can forward its loopback port through an independently authenticated SSH tunnel to the listening host's loopback port. SSH has its own persistent configuration and trust requirements. Never expose a public listener.

1. Compare **all 12 groups** of digits in person or through a different authenticated channel. Type `MATCH` on each side only if they agree. Any other response cancels. Recheck after every restart.
2. Wait for **Paired**. Send one line of printable ASCII at a time, up to 1,024 bytes. Input echoes on the terminal. An empty, oversized or invalid line terminates the session.
3. Type `/quit` to end. A disconnected peer sees a generic stop message. The client sets a five-minute idle poll timeout, a three-minute socket I/O timeout and a one-hour process alarm. There is no offline delivery or resumption.

The executable disables core dumps and process dumpability and requires [memory locking](https://man7.org/linux/man-pages/man2/mlock.2.html) before creating a root or device key. It generates new ML-DSA identities, exchanges public roots, verifies the signed prekey exchange through D2b and confirms the responder before accepting text. No database, transcript file, key export, user identifier or mailbox is used. Frame lengths are bounded at 64 KiB. The peer and the transport can observe connection metadata.

**Trust boundary.** The OS, input stack, terminal emulator, display and peer remain trusted. A PTY can capture every rendered character. Locking pages cannot prevent hibernation images, hardware reads, kernel access, malicious libraries, firmware capture or all memory remnants. Sanitizers can intercept locking calls. This profile makes no hardware memory-encryption or verified-erasure claim. The endpoint has no microphone, camera or call control. The paired macOS preview continues to offer SFrame audio and video with a persistent encrypted vault.

## Reconstruct an attachment without a filesystem

Pass three encrypted shard views in index order, an authenticated object manifest, the 32-byte object key and the three corresponding distinct indices to [reconstruct_in_memory](../native/include/sealed/streaming_files.hpp). The implementation shares the existing Reed–Solomon decoder and streaming authenticated decryption code. It checks the manifest MAC, canonical stripe count, shard lengths and hashes, padding, reconstructed ciphertext, segment tags and final plaintext digest. It returns a clearing `crypto::Secret` only on complete success. Keep that value in scope only for the operation that needs it.

Each of the plaintext and ciphertext buffers is limited to 16 MiB. Budget separately for both buffers, input shards and striping scratch space. The caller must secure its pages, key, manifest and renderer, and supply an authenticated current manifest to prevent rollback. This function handles no remote discovery, upload or data retention. Three of five erasure-coded shards recover ciphertext. They do not split the decryption key.

## Guard a root transition

[GuardedRecovery](../native/include/sealed/guarded_recovery.hpp) is a single-writer, one-attempt coordinator for an opt-in relying party. It authorizes a change of identity pin. It does not recover previous message keys.

1. Enroll distinct, independently verified ML-DSA guardian keys, a separate anchor verification key, a threshold and every active owner device key. Verify ownership and custody out of band. Rebuild the attempt if the roster changes.
2. Supply the current pin and a valid next-epoch SLRR1 transition signed with the existing offline SLH-DSA key and the replacement root. Allow more than seven days of validity for notifications. The coordinator generates a fresh nonce. Its SGR1 challenge binds the policy, account, old and new root digests, epoch, expiry and signed transition digest.
3. Supply authenticated D2b sessions and a queue that copies the encrypted record before returning success. Keep each route on the same session across retries. The coordinator checks device IDs, retries only unqueued devices with the identical encrypted record, and starts the timer after the last successful enqueue. An enqueue does not guarantee that a person saw the warning.
4. Signers independently check the proposed change and recompute the challenge. Submit role-separated signatures from at least the enrolled threshold and from the anchor. The current root or any enrolled owner device may veto unilaterally before application, including during notification. A veto ends the attempt.
5. Apply only after seven days on both the supplied wall clock and the coordinator's steady clock. Wall-clock regression or expiry closes the attempt. Destroying the coordinator loses all votes and elapsed time. A new attempt needs new signatures and alerts.

The coordinator must remain trusted and available. The host must enforce a single active attempt per account, serialize vetoes and application, persist the successful pin atomically and prevent rollback. Existing peers can still accept a valid SLRR1 independently. A deployment must prevent this bypass across all relying parties before advertising a mandatory veto. The library does not attest a physical card, operate a distributed queue, bind keys to distinct humans, or supply a guardian UI.

## Research boundaries reviewed on 2026-12-14

| Goal | What the cited work supports and what remains |
|---|---|
| Silicon and display | [Photonic fingerprints](https://arxiv.org/abs/2611.26079v3) address device identification. A CPU memory controller needs an actual key provisioning and tamper response design. [GPU confidential computing](https://developer.nvidia.com/blog/building-a-zero-trust-architecture-for-confidential-ai-factories/) needs an attested path through capture, rendering and display. Link encryption alone cannot secure the compositor. [Side-channel work](https://ieeexplore.ieee.org/abstract/document/11591846) motivates hardware-specific leakage assessment. Shielding and noise have no universal immunity guarantee. |
| Quantum networking | [QKD deployment constraints](https://www.nsa.gov/Cybersecurity/Quantum-Key-Distribution-QKD-and-Quantum-Cryptography-QC/) include authenticated classical communication and specialized links. No QKD devices or trusted key delivery service are configured. |
| Blind delegation | [Classical-client proposal](https://eprint.iacr.org/2025/734) and [noise and soundness budgets](https://arxiv.org/abs/2606.28139) involve different assumptions. A trap-based design needs a specified client, computation, noise model and failure bound. No delegation or cloud inference runs here. |
| Rotating committees | [Optimistic asynchronous DPSS](https://eprint.iacr.org/2025/880) addresses membership changes and refresh. Implementation needs an authenticated committee protocol, corruption and availability bounds, and epoch agreement. Ordinary ciphertext repair provides none of these guarantees. |
| Historical shares | [PSS without erasures](https://eprint.iacr.org/2026/1072) depends on quantum one-shot signatures and post-quantum extractable witness encryption. Replacing software keys cannot make classical copies self-destruct. No such quantum resources are integrated. |
| Social recovery | [Traceable BUSS](https://eprint.iacr.org/2025/2089) traces at least some colluders through access to a reconstruction box. It gives no basis for identifying every participant from leaked plaintext alone. Signed approvals attest to key use only. |
| Physical observation | A camera can capture an authorized display. Ordinary software capture and compromised sensors are earlier exposure points on current machines. |

## Regression checks

```sh
cmake --build build/volatile --target sealed-terminal-test sealed-direct-session-e2e-test sealed-recovery-test sealed-streaming-files-test
ctest --test-dir build/volatile -R '^(volatile-terminal|direct-session-e2e|identity-recovery-freshness|streaming-files-engine)$' --output-on-failure
bash deploy/controlled/p1_volatile_audit.sh build/volatile
```

The Linux PTY test checks cancellation, fresh pairing and bidirectional text. Exit 77 means the startup protections were unavailable and pairing was skipped. `p1_volatile_audit.sh` additionally asserts non-TTY refusal (exit 3), invalid-argument rejection (exit 2), and zero app-owned persistent files created across `HOME`, `TMPDIR`, and `CWD`. Recovery tests use a controlled clock and two encrypted sessions. The storage tests cover authenticated reconstruction, a changed manifest, a wrong key and a damaged shard. No physical hardware or live seven-day service is exercised by these tests.

## ARM64 Linux VM (`Lima`) & `dm-verity` Read-Only Rootfs Recipe (Development Only)

On Apple Silicon macOS hosts, developers can rehearse the `P1` volatile Linux profile inside an ephemeral ARM64 Linux VM (e.g., Lima over Apple Virtualization Framework) configured with:

1. Swap disabled (`swapoff -a` and zero swap entries in `/etc/fstab`).
2. `ulimit -l unlimited` (or `LimitMEMLOCK=infinity`) for the test user so `mlockall(MCL_CURRENT | MCL_FUTURE)` succeeds.
3. Read-only root image verified via Linux `dm-verity` (`veritysetup format` + immutable root hash checked at boot) with `tmpfs` (RAM-only, `noswap`) overlays for `/tmp` and `/run`.
4. Zero public WAN routes during testing (`deploy/controlled/netns_blackout_check.sh` + `deploy/controlled/p1_volatile_audit.sh`).

**Explicit VM Trust Boundary:** An ARM64 VM on macOS validates Linux binary behavior, `mlockall`/`RLIMIT_CORE=0`, and zero-file app lifecycles ONLY. It does **NOT** isolate guest memory from the macOS host hypervisor, host swap, host crash logs, or host display compositor, and does **NOT** substitute for physical bare-metal Linux + `dm-verity` + measured-boot qualification.
