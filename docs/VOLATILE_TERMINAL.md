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
2. Supply the current pin and a signed next-epoch SLRR1 transition with time for notification and the full veto window. The SGR2 challenge binds the frozen policy, account, roots, epoch, expiry, signed transition and fresh nonce.
3. Deliver the encrypted notices through authenticated D2b sessions. An enqueue starts no timer. Collect the required RREC1 receipts bound to the attempt, notices and devices. A receipt proves endpoint acceptance only. It cannot establish human awareness.
4. Signers independently check the proposal. The full 604,800-second veto period begins when both the required receipts and the guardian and anchor approvals are present. The current root or any enrolled owner device may veto before application, including during notification.
5. Require the wall and steady clocks to cover the full period. Wall-clock regression or expiry closes the attempt. To resume a signed snapshot after reboot, verify external signed elapsed-time evidence bound to the attempt and original window start before applying.

Use a trusted coordinator outside the volatile terminal. Supply a durable `AccountHeadStore` for veto and generation checks and for single consumption of the parent epoch. The host must still protect this state against rollback, serialize decisions and persist the successful pin atomically. All relying parties must enforce this policy before claiming a mandatory veto. Independent SLRR1 acceptance remains possible. The library cannot attest to physical custody or distinct human signers.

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
bash deploy/controlled/p1_volatile_audit.sh build/volatile --require-session
```

The Linux PTY test checks cancellation, fresh pairing and bidirectional text. Exit 77 indicates startup refusal. It does not identify which protection was unavailable. The audit requires exit 0 and the test's completion marker for a session pass. A missing PTY executable or exit 77 yields `INTERACTIVE_SESSION: SKIPPED` and `APP_STORAGE_AUDIT: NOT_EXERCISED`. The command above fails on either skip. Omit `--require-session` only to collect available evidence on an unsupported Linux host.

The audit checks invalid arguments, non-TTY refusal and entries remaining in isolated `HOME`, `TMPDIR` and working directories. The mode 0555 check repeats startup refusal only. It cannot establish a read-only filesystem, absence of transient writes or platform hardening. The [shell regression](../native/tests/p1_volatile_audit_test.sh) exercises these verdicts with synthetic commands and supplies no Linux session evidence.

Recovery tests use a controlled clock and encrypted sessions. Storage tests cover authenticated reconstruction, a changed manifest, a wrong key and a damaged shard. No physical hardware or live seven-day service is exercised.

## ARM64 Linux VM (`Lima`) & `dm-verity` Read-Only Rootfs Recipe (Development Only)

On Apple Silicon macOS hosts, developers can rehearse the `P1` volatile Linux profile inside an ephemeral ARM64 Linux VM (e.g., Lima over Apple Virtualization Framework) configured with:

1. Swap disabled (`swapoff -a` and zero swap entries in `/etc/fstab`).
2. `ulimit -l unlimited` (or `LimitMEMLOCK=infinity`) for the test user so `mlockall(MCL_CURRENT | MCL_FUTURE)` succeeds.
3. Read-only root image verified via Linux `dm-verity` (`veritysetup format` + immutable root hash checked at boot) with `tmpfs` (RAM-only, `noswap`) overlays for `/tmp` and `/run`.
4. Zero public WAN routes during testing (`deploy/controlled/netns_blackout_check.sh` + `deploy/controlled/p1_volatile_audit.sh`).

**Explicit VM Trust Boundary:** An ARM64 VM on macOS validates Linux binary behavior, `mlockall`/`RLIMIT_CORE=0`, and zero-file app lifecycles ONLY. It does **NOT** isolate guest memory from the macOS host hypervisor, host swap, host crash logs, or host display compositor, and does **NOT** substitute for physical bare-metal Linux + `dm-verity` + measured-boot qualification.
