# Distinguishing diagnostic and acceptance archives

[Run 52913356001](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/52913356001) on the initial revision of #193 did not qualify. See the [observations](first-run-193.json). Times are UTC.

- On attempt 1 iOS waited 900 seconds. Job 163815958869 received no runner. GitHub reported a hosted acquisition failure and an ARM64 capacity notice. The native matrix ran after all four dependencies reached a terminal state. Its Linux and macOS checks succeeded.
- Rerunning failed jobs reacquired iOS and also scheduled all three dependent native legs again. Native macOS 163831921676 waited 901 seconds without a runner. It had the same two annotations and zero steps. The run retained two Linux archives with the same name, IDs 18309649698 and 18311965834. Windows had the same naming collision.
- The strict [run verifier](../2026-12-30-interop/verify-run.mjs) requires one transport archive per canonical name. No archive was overwritten, renamed retroactively or removed. No report from this run qualifies another revision.

The updated [workflow](../../../.github/workflows/test.yml) gives the platform archive its original name only when every standalone prerequisite succeeded. Otherwise it prefixes the name with `incomplete-<attempt>-`. This keeps evidence for the failure and prevents an incomplete build from competing with a subsequent acceptance archive. An ordinary failure still allows diagnostics. No check, time limit, platform or required step was removed. A precondition for an eligible archive is not sufficient for release. Verify all seven results, original job provenance, the unique archives and the exact PR or main revision.

If a later run produces duplicate canonical transport names for any other reason, keep it unqualified. Do not select the newest result by time or delete an archive to satisfy the verifier. Hosted runner availability and organization-wide resource usage are outside the workflow's control.
