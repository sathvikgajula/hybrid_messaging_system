# Ideal batch and committed credit accounting

This experiment checks two conditional statements. It supplies no credential scheme. A real issuer must separately demonstrate blindness, context binding, honest authorization and one usable credential per authorized response. The operational permissionless gate stays closed. This checker imports only the isolated [SQLite fixture](../quota.mjs) and Node built-ins. It neither imports nor invokes the classical comparator or the STARK research executable.

## Replay

Use Node 22.13+ and Z3. On Linux the same C adapter as [the composition model](../../formal/composition/README.md) can instead use the installed libz3.so.4 and a C compiler. The runner needs a writable temporary directory. No package installation, account or network access is needed when these prerequisites are present.

```sh
node native/research/pq_zk_admission/accounting/check.mjs
node --test native/research/pq_zk_admission/quota.test.mjs
```

The first command checks exact hashes of the solver input and quota fixture, then requires every named verdict in order. Verify the checker and driver from an independently authenticated revision. The [SMT-LIB input](accounting.smt2) also runs directly in Z3. The [recorded result](verified.txt) used Node 24.24.0, the Linux Z3 4.13.3.0 shared library and the Node flag `--disable-warning=ExperimentalWarning` to omit SQLite's warning from the transcript. All 13 negated obligations were unsatisfiable and all nine possibility checks were satisfiable. These latter checks show that conditions can hold in the model. Only those explicitly starting from enrollment demonstrate a transition from initialization.

## Per-grant theorem

Assume one authoritative, durable, serialized history for issuer debits and one for redemption, with no rewind. Start immediately after atomic enrollment of a fixed grant with 1 to 4,096 distinct authorized serials. Match every released credential injectively to a committed debit. Grant the ideal verifier a correct context check, no acceptance of unissued credentials and a durable unique nonce check.

For any finite interleaving of transactions, including failed writes, revocation and reopening, the counts obey

```
0 ≤ committed redemptions ≤ released credentials ≤ committed debits ≤ grant size.
```

Every selected serial is charged at most once and the corresponding credential can be redeemed at most once. The proof projects any one serial and its credential. Other unspent serials and other still-redeemable credentials form two nonnegative populations. Successful debits subtract a credit. An actual response adds a usable credential and each successful redemption removes one. The conservation equations relate these populations to three independent cumulative counters. The solver checks initialization and preservation of their conjunction for arbitrary valid pre-states, followed by the safety consequences. The conclusion follows by induction on the number of transactions. There is no finite time horizon. Losing a response can destroy a credit. The result gives an upper bound and no availability or fair-allocation guarantee.

| Abstraction | Connection with the fixture |
|---|---|
| Initial grant | `enroll` inserts the policy and all serials in one immediate transaction. A unique constraint applies to serials. A failed enrollment is outside the initialized grant. |
| Issuer guard | `spend` checks input form, active policy, epoch and a nondecreasing clock. A validly formatted unknown or repeated serial can still advance the clock. Expiry is exclusive. |
| Debit | The update matches the scope, serial and unspent flag. A successful committed row change consumes one credit. The model permits a later interruption before a usable result. |
| Reopening and revocation | Failure before commit leaves durable state unchanged. A committed grant revocation prevents future issuance. Previously released credentials require a separate redemption policy. |
| Ideal redemption | The fixture itself only debits credits. Its API supplies no blind issuer or redemption store. The verifier assumptions are independent premises. |

The concrete run uses temporary databases to check observed time, unknown and repeated serials, reopen after a lost response, and revocation. The separate existing quota tests exercise concurrent processes, enrollment rollback, grant bounds and expiry. These are selected implementation checks. No refinement theorem for SQLite, trusted time, power loss, independent replicas, issuer diversity, Sybil resistance or economic admission follows.

## Restricted transcript theorem

Fix a completed homogeneous batch, its public challenge and size, a common sequence of public credential labels and validity decisions, and the same transaction success schedule. The public view consists of that batch header and the ordered labels and acceptance bits. Assume an ideal blind issuer for which assigning the labels bijectively to distinct eligible holders changes none of those public inputs. The label uniquely identifies a credential within this batch. No holder identity, issuance credit, private request, response, clock reading, timing, transport observation or failed issuance pattern is visible.

To prove invariance under one exchange, represent the verifier's private spent bits by an integer array indexed by the holder of each credential. Each holder has one credential in this batch. Swap two private holder positions and route each public request to the corresponding exchanged index. The two arrays start symmetric on their empty positions. Z3 proves equality of the acceptance bit and preservation of the exchanged-array relation after each request, including refusal and repeated requests. Induction gives equal public outputs for the full sequence. Any finite permutation decomposes into such exchanges. A singleton batch has only the identity permutation and provides no anonymity set.

A separate four-credit example executes SQLite debits and compares all 24 private assignments over a fixed eight-request trace with repeats. Its 192 redemption decisions come from an ideal in-memory set. The result is conditional symmetry of this narrow view. Computational unlinkability, the assumed blindness, correlation resistance, an anonymous PQ issuance implementation, review and production authorization remain open.
