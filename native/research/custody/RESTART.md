# Disposable wrapping key and counter restart test

This RES trial checks storage ordering for one synthetic capsule under a single
writer. It runs outside the MLS and product processes. Nothing here enables a
messenger, a production key provider or a persistent P1 or P2 endpoint.

## Local transaction checks

Run `bash native/research/custody/restart_test.sh` on Linux with a Java 17+
JDK, Bash, GNU coreutils and OpenSSL. No account, token, network, permission
change or physical device is needed. The test creates an empty temporary
directory and deletes it on exit. Like the hosted fixture it requires a host
without TPM device nodes. The explicitly selected file model uses public
deterministic markers and a plain counter. It exercises I/O and recovery, and
provides no encryption, TPM or PKCS#11 evidence.

## Hosted software token checks

The existing [trial](README.md) runs the same checks with swtpm and SoftHSM,
inside its disposable mount and loopback network namespaces. Run
`bash native/research/custody/trial.sh` on an isolated Ubuntu Actions worker
meeting the existing prerequisites. The worker must never expose a real TPM.
The swtpm path has no fallback to the file model.

After the original version test empties the token, the fixture provisions a
separate counter at `0x1500017`. SoftHSM creates each nonextractable wrapping
key. An ephemeral PKCS#11 helper mints a new synthetic data key as a sealed
capsule. A fresh process opens it directly into a separate worker's pipe.
Only that worker returns a SHA-256 fingerprint for comparing bytes across
restarts. The journal writer never receives the raw data or wrapping key.
The trusted fixture supplies the disposable login PIN again on each open.
The TPM2 PKCS#11 login check is separate from SoftHSM's AES operation.

The [first diagnostic](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53064786592/job/164323317398)
returned TPM error 0x921 and CKR_PIN_LOCKED during the third abrupt restart.
A non-orderly restart can count against the TPM dictionary-attack limit
([TCG architecture, section 16.8](https://trustedcomputinggroup.org/wp-content/uploads/Trusted-Platform-Module-2.0-Library-Part-1-Architecture_Version-185_pub.pdf#page=149)).
The diagnostic did not measure the internal counter. The fixture never
resets lockout, changes device policy or retries denied logins.

Seven independent trials each provision their own disposable devices once.
Each runs the entire transaction sequence with five interrupted writers,
seven TPM restarts and four mandatory refusals. Exactly one restart in
each trial is abrupt, in turn after initial publication, each writer stop
in the table below, and the final uninterrupted rotation. At the six
control points [tpm2_shutdown --clear](https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_shutdown.1/)
requests an orderly TPM_SU_CLEAR shutdown before stopping the simulator.
This is a shutdown type, distinct from erasing the TPM. The selected
abrupt point omits shutdown. In both cases the fixture terminates its child
with SIGKILL, waits for it and reopens the same state directory, NV index
and token stores. Each check requires successful login, a new journal
process, the correct version and fingerprint, and empty secret storage at
the end. Any failure stops the matrix. This isolates each cut. It does
not establish availability through repeated abrupt restarts in one lockout window.

## Commit rule

The fixed 100-byte record contains a big-endian 64-bit epoch, a 60-byte
authenticated capsule and the worker's 32-byte fingerprint. The two slots
alternate by epoch. The writer holds an exclusive lock and verifies the
current record before preparing another. The trial derives public object IDs
and associated data under separate labels from the epoch in its single-use
empty token. Independent roles and users must never share this namespace.

It persists the new record with a file sync, atomic rename and directory sync,
then verifies its bytes before advancing the external counter. The NV increment
is the commit point. Startup authenticates only the slot selected by NV,
retires the neighboring keys, removes abandoned files and rechecks NV before
reporting success. Explicit idempotent cleanup tolerates a completed deletion.
Strict retirement used in the other tests still requires a present key.

| Writer stops without running cleanup | Required result on restart |
|---|---|
| After object creation | Previous version and fingerprint |
| After syncing the temporary capsule | Previous version and fingerprint |
| After publishing and verifying the alternate slot | Previous version and fingerprint |
| Immediately after counter advancement | New version and fingerprint |
| After retiring the previous key | New version and fingerprint |

A subsequent uninterrupted rotation must survive another restart. Missing,
stale, truncated and mismatched capsules must all refuse service. Restoring the
exact current capsule must succeed. Never bootstrap a missing committed slot.

These tests assume a trusted, non-rewound counter and provider, restricted
access, a single provisioned fixture, no concurrent external writer and honest
filesystem synchronization. Interruption during initial provisioning requires
discarding the disposable fixture. The test does not model a loss inside a TPM
command, rollback of both storage domains, revocation of a compromised PIN or
physical erasure. The private tmpfs survives child termination only. Actual
power removal, attestation, persistent supervisor integration with both MLS
libraries, platform Keychain bindings and independent review remain open.

## Two cold Linux boots with a mixed MLS group

This separate RES test uses the 0x0021 OpenMLS admin and mls-rs member.
Build the Release interop executable and adapter with SEALED_RESEARCH_MLS
enabled. Run as an unprivileged Linux x86-64 user from the repository root.

```sh
bash native/research/custody/cold_boot.sh \
  build/local/interop-cargo/release/sealed-mls-interop \
  build/local/sealed-mls-interop-adapter-test
```

Set COLD_KERNEL to a trusted Linux bzImage with built-in virtio PCI, ext4
and devtmpfs, COLD_BLOCK to its uncompressed virtio_blk.ko, SOFTHSM_MODULE
to libsofthsm2.so and SOFTHSM_INCLUDE to the provider header directory.
The harness uses trusted build outputs, the C++20 compiler, static BusyBox,
cpio, gzip, OpenSSL, e2fsprogs, SoftHSM2, GNU tools and QEMU. If using an
unpacked firmware tree, supply both COLD_FIRMWARE and COLD_BIOS. Only use
disposable test tokens. The controller builds a private initramfs with a
fresh test PIN and creates an empty ext4 image. Neither image is evidence
for distribution.

Two independent QEMU processes boot without NICs or shared host directories.
The first saves both parties and leaves a commit pending. The second boots
from scratch with the same disk, rejects a changed controller digest, resumes
the pending epoch, checks old and fresh traffic in both directions, and checks
replay rejection and token cleanup. The test fails for identical boot IDs.

Measured on 2027-01-02 with Linux 6.12.117+deb13-cloud-amd64 under TCG.
Two boots passed at epoch 2 with two prior messages, two fresh messages and
three rejected replays. This assumes an honest external controller holding
the checkpoint digest. Shutdown was clean. Physical host restarts, power
loss during writes, rollback of the controller, hardware custody and
independent peers remain untested here.
