# Shared epoch membership · RES only

Run `bash native/research/pq_zk_admission/epoch/check.sh` with a little-endian Linux host, C++23, OpenSSL 3 and Node 22.13 or later. No network, account, production endpoint or production authority participates. Keep the [disclosing path](../merkle/README.md) as a negative control.

The eight authorized clients each draw a separate 48-byte secret. One authority pins eight distinct requests in sorted order under a single immutable (origin, epoch) row. Everyone receives the same bulletin. The client checks its locally pinned root without a per-leaf query. The context is SHAKE256 with a 48-byte output over the version, fixed origin, epoch and validity interval. The circuit proves both of the following with the same witness.

- The leaf SHAKE256(1, context, secret) reaches the pinned depth-three root through three private sibling and direction choices. Each parent uses a distinct level tag from 3 through 5.
- The public nullifier is SHAKE256(2, context, secret). A second randomized proof from that secret consumes the same quota entry.

All tags are 64-bit little-endian integers. Each hash invocation inside the circuit absorbs exactly 104 bytes and emits 48 bytes. Node constructs the public reference independently. The proof uses the three-view MPC-in-the-head method of [ZKBoo](https://eprint.iacr.org/2016/163) with adjacent views and transcript compression as in [Chase et al.](https://eprint.iacr.org/2016/1110). This is a separate implementation for this relation. There is no arithmetic trace or unmasked STARK mode.

Each repetition independently XOR-shares the witness and masks every nonlinear word with two adjacent SHAKE256 tapes. The commitment binds the round, party, tape seed, input share, nonlinear transcript and both output shares. Fiat–Shamir hashes the entire statement, output shares and commitments before choosing 438 independent trits by rejection sampling. Only two views open. The checker reconstructs one and infers the third output share from the public statement. Secret seeds and transcripts are never reused across proofs. The ideal interactive repetition term is (2/3)^438. This is **not** a concrete quantum security estimate for the noninteractive implementation. The random-oracle transform, masking, implementation, side channels and deployment require independent review. Only synthetic private inputs belong in this process.

## Evidence limits

The test checks exact byte disclosure of all eight labeled requests and secrets anywhere in each token. The old path disclosed enough information to reconstruct eight requests. Zero direct matches does not prove statistical or computational unlinkability. Timing, small anonymity sets, issuer equivocation, malicious enrollment and network metadata remain outside this test.

A 10,813,440-byte token includes a 48-byte nullifier. This cost rules out sending these proofs on sparse links. Verification precedes a serialized SQLite transaction with a fresh policy check and a unique nullifier insert. Tests include two independent writer processes racing, a third process reopening the database, a rerandomized spend, root pinning, expiry, monotone local time, revocation of an unused credential and transcript mutations. A rollback-resistant single writer, trusted clock, authenticated common bulletin and one entitlement per participant are assumptions. Do not enable permissionless mode or treat this as a Privacy Pass wire format.

## Symbolic admission checks

Use [ProVerif 2.05](https://bblanche.gitlabpages.inria.fr/proverif/manual.pdf) with `bash native/tools/verify_proverif.sh`. The two experiments use the same public proof constructor and verification rules. Only a secret matching the leaf, epoch, path, pinned root and nullifier can satisfy a rule. The public checker can be applied to arbitrary terms. There is no public projection from a proof to its witness. This is an ideal hiding and soundness assumption.

- [Holder swap](../../formal/admission_swap.pv) checks observational equivalence for one shared epoch. The observer knows the two labeled requests, chooses the other six leaves, sees the bulletin root and observes both anonymous presentations in one order or the other. There is no state table in the equivalence experiment.
- [Spending](../../formal/admission_spend.pv) checks ordinary and injective agreement from acceptance to issuance with a fresh ledger per epoch. The ledger serializes two accepted spends, allowing a rejected rerandomized repeat between them. There are positive traces for both holders spending, rejecting a different proof for an already spent nullifier, and subsequently accepting the other holder. Issuance events bind the public root to the corresponding private entitlement and never publish a request-to-nullifier map.

Both experiments restrict the two target leaves to the first sibling pair. Other subtrees are opaque context. The second model abstracts serializable insertion, with no table rollback, network metadata, issuer compromise or arbitrary number of spend attempts. Neither result establishes the computational properties of the concrete MPC transcript, the deployed anonymity set or the storage implementation.
