# Consolidation inventory (2026-12-07)

Base `6b364f5`, initial published consolidation `d08e9cd` (38 ahead, zero behind, 49 files). See the [consolidation PR](https://github.com/sathvikgajula/hybrid_messaging_system/pull/66) for the reviewed head, Actions checks and integration record.

## Active stream dispositions

| Branch | Tip | Disposition |
|---|---|---|
| `pqc/cor-11-upload-relay-publication` | `07d667d` | Merged into consolidation (base) |
| `pqc/cor-foundations-acceptance` | `67e1bb1` | Merged; kept capped strict JSON over rotation’s uncapped body read |
| `pqc/cor-05-pq-rotation` | `e111897` | Merged; outbox preserve retained |
| `pqc/cor-15-hybrid-tls` | `ad7594c` | Merged (staging/scripts; no prod deploy keys) |
| `pqc/cor-14-media-capability` | `e1fc5fb` | Merged (capability harness only) |
| `pqc/cor-16-17-app-benchmarks` | `7c9897e` | Merged (harness + evidence JSON) |

## Preservation and verification

All six tips are ancestors of `488874b` and its consolidation successors. The only other historical branch tip outside the consolidated ancestry, `ff27ede`, has exactly its integrated parent’s tree. The published XFTP tip matched the stale primary index. The untracked recovery note and local instruction whitespace were preserved separately, along with worktree data and refs, before path-specific recovery. The GitHub account and project write access worked in the approved local execution context; no credential reset was needed.

The full command is `.venv-pqc/bin/python -m pytest tests/ -q --tb=line -ra`. Additional checks exercised frontend syntax, live relay recovery hooks, benchmark workloads, and nine HTTPS/WSS staging paths, including rejection of classical-only peers under the hybrid-required profile. Neither local transport staging nor a media capability survey establishes production deployment, PQ certificates or PQ media. See the PR for exact run evidence.

On functional tip `f95f6161c72bd37d6b42de4563897cba322b317d`, macOS Python
3.12.0 (`cryptography==51.0.0`): **300 passed, 0 failed, 0 skipped, 6 subtests
passed**. One upstream warning: Starlette TestClient uses AnyIO's deprecated
`BlockingPortal` type alias. Isolated `SEALED_DB`, `SEALED_XFTP_DIR`, and
`SEALED_DATA_DIR` were used; no operational database was migrated.
