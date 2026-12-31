# Protected integration evidence · 31 December 2026

The [ledger](../../../docs/v3/COMPLETION_LEDGER.md) records the tested engineering revisions. The [#191](pr-191.json), [#192](pr-192.json) and [#193](pr-193.json) receipts identify the PR base and head, GitHub test merge, merged parents, final tree, run IDs, final-attempt check IDs, original producers, UTC job timestamps, archive IDs, SHA-256 digests and H2/H3 timings. Replayed commits include their original synthetic IDs. Change 34 is the scheduling mirror of #191 and was omitted.

## Measurements

[Why the initial #193 run was rejected](DIAGNOSTICS.md). Artifacts of that run are excluded from all accepted reports.

The gap is from the end of iOS to creation of the successful native Mac job, in seconds. Allocation is the interval from creation to GitHub's reported start with a nonzero runner and real steps. For a retry the gap includes time before resubmission. The [#191 acquisition record](../2026-12-30-reciprocal/acquisition.csv) documents the first PR row. On #193 main, [job 163854910093](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/52924388036/job/163854910093) ended after 901 seconds with no runner and no steps. GitHub again reported hosted ARM64 capacity constraints. The retry reused all six earlier successes. The final columns are measured Linux impairment results, rounded to 0.001 ms. Exact nanoseconds are retained in JSON. These are isolated CI runs on synthetic fixtures. They do not estimate network latency in the field.

| PR | Event | Run | Mac attempt | Gap s | Allocation s | Packet drops | H2 recovery ms | H3 recovery ms |
|---|---|---|---:|---:|---:|---:|---:|---:|
| 191 | pull_request | 52899962549 | 2 | 1450 | 3 | 61 | 161.421 | 188.228 |
| 191 | push | 52905041149 | 1 | 197 | 3 | 87 | 296.772 | 174.530 |
| 192 | pull_request | 52908044576 | 1 | 234 | 2 | 70 | 291.556 | 171.026 |
| 192 | push | 52910672918 | 1 | 143 | 3 | 59 | 178.729 | 175.315 |
| 193 | pull_request | 52921045792 | 1 | 196 | 303 | 69 | 179.340 | 368.102 |
| 193 | push | 52924388036 | 2 | 3503 | 2 | 72 | 157.268 | 637.511 |

## Reproduction and limits

Run the following from this directory to check the public transcripts for internal consistency.

```sh
shasum -a 256 -c SHA256SUMS
node verify.mjs
node --test verify.test.mjs
```

For full verification, recover the original job histories, producer output, downloaded archives and Git objects as specified by the [offline verifier](../2026-12-30-interop/README.md#checking-another-github-run). Pin the expected run coordinates independently. For each PR use its head, branch, test merge and base. For each main run use its main SHA as both head and checkout, branch main and a dash for the base. Recheck [request timing](../2026-12-30-reciprocal/schedule.mjs) separately. Compare the five verified rows to the reports for that run. Before integrating, also check the live rules, current base and head, review state and all seven Actions contexts.

The offline result depends on authentic metadata and complete private inputs. It covers the three transport-producing archives. It does not authenticate every platform binary or constitute a reproducible-build attestation. Original logs, raw archives and random trace challenges stay out of the public record. The ordinary build excludes the [isolated experimental group suite](../2026-12-30-reciprocal/README.md).
