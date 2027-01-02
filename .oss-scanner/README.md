# Offline Linux evaluation

The [profile](project.yaml) is intentionally disabled. No enrollment or automated email. The placeholder is not a delivery address. The format and /src convention follow the [upstream template](https://github.com/anthropics/oss-scanner/tree/main/templates). This checkout only supports isolated correctness tests.

## Trust and preparation

Use a disposable Linux x86-64 worker with Docker and BuildKit, Git, Node 22.13+ and a JDK 17+. Review the exact source and grader separately. Reproduce the existing product job's static OpenSSL 3.5.10 build and verified SQLCipher 4.21.0 amalgamation in build/provider and build/vault-dep. Use a fresh path for both output files and evidence directories. From the repository root run

```bash
d=$(mktemp -d)
export SEALED_TOOLCHAIN_FILE="$d/base.id"
bash native/tools/offline/qualify.sh prepare "$SEALED_TOOLCHAIN_FILE"
```

Preparation uses the network for Ubuntu packages. The base platform manifest is pinned. Ubuntu package availability and versions can change. The local Docker image ID binds the resulting filesystem and metadata. Keep that image in the same Docker daemon. The candidate is never executed during dependency preparation.

## Offline build and execution

Use the run ID and attempt from the independent job record. For a purely local trial use distinct positive integer labels and identify it as local. No GitHub credentials are required.

```bash
GITHUB_RUN_ID=1 GITHUB_RUN_ATTEMPT=1 bash native/tools/offline/qualify.sh run "$d/output"
```

The build uses a Git archive of HEAD. It cannot see .git, host caches, untracked files or local edits. It requests no build network. The test container runs as an unprivileged user with loopback only, all capabilities dropped, no privilege gain and no host bind mounts. It receives no deployment credentials. The host collects only the CTest JSON and JUnit records and package list. Keep test logs private. Remove the disposable worker and images after collecting authorized evidence.

The Linux CMake profile includes SQLCipher, HTTP/2, HTTP/3, Opus, the independent software H.264 test and the enabled research tests. Its runner also invokes the audit, two symbolic state checks and local custody transaction model. It excludes privileged namespace tests, hardware providers, Apple frameworks, Windows, Qt UI, mobile SDKs, Tink, Rust MLS and separately provisioned proof binaries. Those retain distinct acceptance gates. Never use this profile to report full cross-platform execution.

The 90-case Linux registry includes the libsodium-dependent research test. The build disk holds the private temporary shell fixtures for the terminal and network decision tests. The shared temporary mount stays non-executable. A missing, unexpected, repeated, failed or skipped test invalidates the grade. Review changes to the host registry before accepting a changed test suite.

## Independent check

Preserve the host's SEALED_OFFLINE_RECEIPT log line separately. Authenticate the job, checkout, image and source digests and compare the grading code to a trusted revision. From that trusted checkout run

```bash
node native/tools/offline/grade.mjs grade "$d/output" "$pin" "$commit" "$tree" "$run" "$attempt" "$toolchain" "$image" "$source" "$repeat"
```

The final four arguments are hexadecimal SHA-256 values without prefixes. The checker requires byte equality to the outside digest, checker and XML reader identity, a complete unique set of case names, all mandatory IDs and zero skips or failures. It reads data without loading worker code. It cannot establish that a compromised worker actually ran the cases. A modified host or a replaced external digest invalidates the trust assumption. Compare independently produced artifacts and reports before integration.

The review boundaries draw on the [trusted change warning](https://github.com/anthropics/claude-code-security-review#security-considerations). The explicit test registry and network-independent workload follow ideas from [Evals](https://github.com/openai/evals) and [SWE-Lancer](https://deploymentsafety.openai.com/deep-research). No model calls, paid services or external review automation are required. [Crypto notes](https://github.com/anthropics/crypto-notes) are exploratory material and supply no release assurance.
