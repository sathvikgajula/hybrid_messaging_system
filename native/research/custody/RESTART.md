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

The fixture terminates its own software TPM with SIGKILL, waits for that child
and starts it from the same state directory seven times without reprovisioning.
Each check starts a fresh journal process. The trial requires the expected
version and fingerprint, checks token login again and verifies that final
cleanup leaves no secret objects.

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
