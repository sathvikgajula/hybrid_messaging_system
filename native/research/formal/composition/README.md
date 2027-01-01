# Conditional safety across crashes and epoch changes

This isolated research model composes two state machines under one scheduler. They share a worker failure event. They have independent keys and version numbers. The two-previous-epoch bound applies to the MLS research adapter. A losing direct session instead has a finite set of frozen message keys and a shared message and receipt budget.

## Replay

From the repository root with Node 22 or newer and a local Z3 installation, run

```sh
node native/research/formal/composition/check.mjs
```

The runner prefers the Z3 binary. On Linux where only the shared library is installed, it compiles [a small adapter](z3-driver.c) in a fresh temporary directory with the system C compiler and links libz3.so.4. Neither path downloads packages. Use a trusted toolchain. The check applies a 60-second solver limit and rejects missing, surplus, mismatched or unknown answers. The reviewed query SHA-256 covers the emitted obligations, labels and expected verdicts. It depends on a separately authenticated checker.

To inspect exactly what was checked, run

```sh
node native/research/formal/composition/check.mjs --emit > composition.smt2
sha256sum composition.smt2
z3 -smt2 composition.smt2
```

The command with `--emit` only prints queries. The default command verifies all verdicts. The [recorded run](verified.txt) used the Linux shared library fallback with Z3 4.13.3.0 and Node 24.24.0. It checked 35 unsatisfiable obligations and eight satisfiable witnesses. The checker trusts the selected solver and the translation to SMT-LIB.

## Statement and proof

Let a trace start in the initial column of [the model](model.mjs). At each step choose any valid input, including a crash or an unrelated event. For every finite trace and every choice of target group epoch and losing direct key position, the following hold.

1. Crossing two distinct device IDs chooses the lower initiator regardless of which endpoint is local. Equal IDs cannot cross. The loser cannot derive new keys thereafter. Its selected position can be consumed at most once, with no new KEM turn. A drain has at most 16 initial keys and 32 committed message or receipt events. At the next applicable lookup it retires on a backward observation or at the exclusive 300-second deadline.
2. The selected MLS position, if still unused, is available exactly at ages zero, one and two. Publication consumes it permanently. An epoch advance or publication increments the version. Outdated work cannot authorize a commit. A crash drops both pending snapshots and preserves the durable state. Restart alone cannot publish a value.
3. A snapshot labels all retained group positions exposed. Exposure after the projected key has been consumed or aged out cannot newly disclose it. Previously disclosed material remains disclosed. Current exposure influence persists until the first authenticated, independent honest contribution. Its absence continues until another exposure. Thus the conclusion depends on an explicit healing event and gives no time bound on healing.
4. Accepted direct drain operations preserve group custody, and group publication or rotation preserves direct custody. These statements are about logical state, with no claim of traffic or implementation noninterference.

[The checker](check.mjs) encodes a total, deterministic successor for each input in quantifier-free linear integer arithmetic. All free integers range over their entire indicated domains. Five base obligations refute an initial violation of each invariant component. Five step obligations assume the conjunction in the pre-state and refute each possible post-state violation. Induction on trace length yields the conjunction after arbitrarily many transitions. The remaining 25 obligations refute prohibited one-step outcomes from invariant states. For example, the model shifts three presence bits while the invariant independently computes the age of the selected slot. The influence bit is checked against the relative order of two unbounded event timestamps.

The satisfiable queries separately require a nonempty initial state and seven concrete trace shapes from initialization, including a 32-receipt history, concurrent stale candidates, crashes before and after publication, a late cached key, an unseen first turn, exposure and healing. They prevent an always-rejecting or inconsistent model from passing these checks. The traces demonstrate reachability. They impose no horizon on the induction.

## Correspondence and limits

| Model choice | Source or premise |
|---|---|
| Integer device order, losing derivation flag, selected key, cache and derivable budget | [DirectSession](../../../src/direct_session.cpp), [D2b specification](../../../../docs/v3/D2B_PROTOCOL_SPEC.md#53-simultaneous-initiation-tie-breaker). Device ranks abstract unsigned bytewise order. One crossing and one retired record are projected. The slot parameter names a position after trimming existing skipped keys. |
| Event count and read ticket | [Vault](../../../src/vault.cpp). The count starts at zero and denotes the stored revision minus one while live. Another committed position can leave the candidate stale. Time is a supplied reading. A dormant record can persist until checked. |
| Epoch shifts and selected publication | [OpenMLS and mls-rs configuration](../../openmls/interop/src/main.rs) and [snapshot](../../openmls/interop/src/adapter/snapshot.rs). Version is a logical count of projected commits. Other recipients, fork choice and group authorization are outside this projection. |
| Verified and exact inputs | Successful context, peer, transcript, session, direction and identity checks as applicable. Receipts represent independently validated fresh events. Duplicate receipt detection and cryptographic authentication are premises. |
| Crash and restart | Serialized, atomic, non-rewinding durable writes. A crash is ordered immediately before or after publication. Volatile candidates are handles. Independent recovery of committed storage is assumed. |
| Exposure and healing | Logical dependency labels for group state under ideal deletion, one-way evolution and fresh independent contributions after control has ended. Remaining receive keys are sensitive. Exposure does not model restored backups, retained plaintext, concurrent active control or side channels. |

This theorem covers the abstract transition relation. A computational FS/PCS reduction, refinement of both libraries and the SQL transaction layer, physical erasure, power-loss monotonicity, active compromise and deniability require separate evidence. No product gate changes.
