# D2b computational lemmas · RES

[CryptoVerif 2.13](https://bblanche.gitlabpages.inria.fr/CryptoVerif/) proves five conditional queries in [d2b.cv](d2b.cv). Its [manual, §6](https://bblanche.gitlabpages.inria.fr/CryptoVerif/manual.pdf) identifies `-lib pq` as the post-quantum library. The proof uses only that library’s assumptions, with the interpretations below. No product gate changes.

## Composed session

[The paired experiments](session.cv.in) use the same setup, session identifier and ratchet state. The runner selects K for a pre-encryption key experiment or P for a fixed 32-byte payload experiment and verifies the exact hashes of both generated files. Both retain the setup correspondences and add an injective correspondence from honest healing decapsulation to contribution. The latter models an already authenticated peer turn, with no adversarial delivery channel between its encapsulation and decapsulation.

The network learns the epoch-1 root, advanced send chain, reverse chain, both device signing seeds and the ACK and confirmation keys. The refresh uses the honest peer key bound into that first turn, whose private seed remains outside the snapshot. The next public contribution advances to epoch 3. The epoch-2 chain advances twice before disclosure and the reverse chain advances once. In K, DM0, both consecutive epoch-2 keys and the first epoch-3 key each stay pseudorandom given the other three. In P, all four ciphertexts are observable and each random payload stays secret given the other three. The earlier three-message experiment disclosed the epoch-2 chain one step sooner.

The payload experiment assumes one-use nonce-based AEAD with an abstract fixed nonce per independent message key. The C++ profile derives a nonce using that key and session data. Applying the theorem to the native scheme still requires justification for that combined primitive. There is no claim of integrity for arbitrary receiver inputs, availability, active recovery after credential takeover, multi-session credential reuse, skipped-key compromise or physical erasure. Setup and derivation assumptions below still apply. The original five queries and the two seven-query runs are conditional CryptoVerif results, with several repeated correspondences. They do not certify the entire D2b implementation.

## What the original five queries cover

The model runs polynomially many independent copies of two experiments. Each secrecy query compares the array of 256-bit message keys to independent random keys. These are keys before encryption.

| Experiment | Result and disclosure schedule |
|---|---|
| Setup signatures | Each verified prekey has a distinct matching signing event. Each verified init with OPK decapsulation matches a distinct signing event with the same signed fields, ciphertext and OPK secret. Each copy has a fresh pinned device pair, one OPK and one setup attempt. This limits the injectivity claim. |
| Forward secrecy | The network supplies the SPK contribution and the rest of the init header. After signature verification, OPK decapsulation and one root advance with a public contribution, it obtains both signing seeds, RK1, the advanced send chain, reverse chain, ACK and confirmation keys. DM0’s key remains pseudorandom. RK0, the initial send chain, OPK seed, encapsulation coins and derived shared secret stay erased or unexposed. |
| Recovery | The network supplies the prior root and session ID. A genuine peer key with an unexposed seed supplies fresh KEM entropy on the first turn. The second contribution is public. Both successor chains are exposed. Each of the two first message keys remains pseudorandom even when the other is public. The experiment assumes authentic delivery of the fresh turn and no further root disclosure. |

## Assumptions and correspondence

The [native schedule](../../../src/direct_session.cpp) uses [HKDF](https://www.rfc-editor.org/rfc/rfc5869.html) with public salts. Ordinary secret-key HMAC PRF security alone does **not** justify the three extra extraction assumptions. Each row below assumes a post-quantum PRF in the hidden argument. The table writes HMAC with its actual key first. The symbol `||` denotes concatenation.

| Model function | Interpretation with hidden argument in bold |
|---|---|
| `extractOPK` | HMAC(48 zero bytes, SPK contribution &#124;&#124; **OPK contribution**) |
| `extractFresh` | HMAC(session ID, exposed root &#124;&#124; **fresh KEM contribution**) |
| `extractRoot` | HMAC(public salt, **root** &#124;&#124; suffix). One PRF covers both the empty suffix and a public 32-byte contribution. Padding a 32-byte session ID to 48 bytes with zeros preserves HMAC key normalization. |

The secret-key HMAC PRF covers single-block expansion and the two labeled chain outputs. The model uses the distinct ASCII labels and field order of `chain_step`, `ratchet_root_key` and `derive_epoch_chain_key`. The library’s bijective split takes the first 32 bytes of a 48-byte output. Public hash and info encodings are functions. The prekey and init signing contexts have disjoint injective encodings.

The targets are [ML-KEM-768](https://csrc.nist.gov/pubs/fips/203/final) and [ML-DSA-65](https://csrc.nist.gov/pubs/fips/204/final) under `IND_CCA2_KEM` and `UF_CMA_proba_signature`, including the library’s collision bounds and exact honest correctness. The full log retains symbolic probability bounds. Concrete instantiation, including any honest decapsulation failure term, remains open.

The two experiments do not prove [the full protocol](../../../../docs/v3/D2B_PROTOCOL_SPEC.md). Reused credentials, trust validation, replay across transactions, active interference during healing, AEAD and nonce use, KC and receipt verification, skipped keys, retained seeds, persistence, implementation refinement and physical erasure remain outside this proof.

## Offline replay

Obtain the [source archive](https://bblanche.gitlabpages.inria.fr/CryptoVerif/cryptoverif2.13.tar.gz) in advance. With OCaml 4.08 or newer, OpenSSL CLI, tar and standard Unix tools, run from this directory.

```sh
sh check.sh /path/to/cryptoverif2.13.tar.gz
```

The script verifies the [OPAM source SHA-512](https://opam.ocaml.org/packages/cryptoverif/cryptoverif.2.13/) before extraction, builds in a private temporary directory, checks the generated PQ library digest and compares the query results and model digest to [verified.txt](verified.txt). A trusted directory containing the built executable and `pq.cvl` can replace the archive for local reruns. That mode trusts the binary. Set `CV_FULL_LOG=1` to emit all game transformations and bounds. The proof introduces no product build dependency.
