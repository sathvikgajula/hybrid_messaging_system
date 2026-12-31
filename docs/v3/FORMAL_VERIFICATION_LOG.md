# Sealed V3 — Formal Verification Execution Log (`sealed.v3.d2b.v1`)

This is a record of the PR #139 run below. Its 18 results cover the four D2b models. The [current ProVerif harness](../../native/tools/verify_proverif.sh) expects another nine results from three separate recovery and committee models. Check the run for the exact commit under review before citing a CI outcome.

## 1. Execution Provenance

- **Tool:** ProVerif `2.05` (built from SHA-256-verified upstream source `https://bblanche.gitlabpages.inria.fr/proverif/proverif2.05.tar.gz`, SHA-256 `4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4`, OCaml 4.14.1, `-nointeract` CLI build).
- **CI Job:** `formal-verification-proverif` (`.github/workflows/test.yml`), runner `ubuntu-24.04` X64.
- **Verified CI Run:** [48194784542](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/48194784542) (Job ID `147931593550`, PR `#139`, commit `d706d5085306da047334326c8a890d7ce51df74a`, duration 29s).
- **Reproducible Harness:** `native/tools/verify_proverif.sh` (zero Python; runs continuously on every PR and `main` push).

---

## 2. Verbatim ProVerif 2.05 Verification Results (18/18 Assertions Passed)

```text
=== Executing ProVerif on gate_d_d2b.pv ===
RESULT not event(BobRecvDM0(a,b,m)) is false.
RESULT not event(AliceConfirmed(a,b,rk)) is false.
RESULT not event(BobRecvDM1(a,b,m)) is false.
RESULT not attacker(dm0_secret[]) is true.
RESULT not attacker(dm1_secret[]) is true.
RESULT inj-event(BobAcceptInit(a,b,spk,opk,rk)) ==> inj-event(AliceInit(a,b,spk,opk,rk)) is true.
RESULT inj-event(AliceConfirmed(a,b,rk)) ==> inj-event(BobConfirm(a,b,rk)) is true.
RESULT inj-event(BobRecvDM1(a,b,m)) ==> inj-event(AliceSendDM1(a,b,m)) is true.
PASS: gate_d_d2b.pv (8/8 assertions verified)

=== Executing ProVerif on gate_d_d2b_fs.pv ===
RESULT not event(BobRecvDM0(a,b,m)) is false.
RESULT not event(BobRecvDM1(a,b,m)) is false.
RESULT not attacker_p1(dm0_secret[]) is true.
RESULT not attacker_p1(dm1_secret[]) is true.
PASS: gate_d_d2b_fs.pv (4/4 assertions verified)

=== Executing ProVerif on gate_d_d2b_pcs.pv ===
RESULT not event(BobRecvDM1(a,b,m)) is false.
RESULT not attacker(dm0_secret[]) is false.
RESULT not attacker(dm1_secret[]) is true.
RESULT inj-event(BobRecvDM1(a,b,m)) ==> inj-event(AliceSendDM1(a,b,m)) is true.
PASS: gate_d_d2b_pcs.pv (4/4 assertions verified)

=== Executing ProVerif on gate_d_d2b_kci.pv ===
RESULT not event(BobAcceptInit(a,b,spk,opk,rk)) is false.
RESULT inj-event(BobAcceptInit(a,b,spk,opk,rk)) ==> inj-event(AliceInit(a,b,spk,opk,rk)) is true.
PASS: gate_d_d2b_kci.pv (2/2 assertions verified)

ALL 18 PROVERIF FORMAL ASSERTIONS ACROSS 4 D2b MODELS PASSED.
```

---

## 3. Property Coverage & Honest Scope Boundaries

| Model | Properties Verified by ProVerif 2.05 | Reachability / Non-Vacuity Proven? |
|---|---|---|
| `gate_d_d2b.pv` | Active Dolev-Yao confidentiality of DM0 & DM1; injective initiator auth (`BobAcceptInit`), injective responder key confirmation (`AliceConfirmed`), injective symmetric-only ordinary DM auth (`BobRecvDM1`). | Yes (`BobRecvDM0`, `AliceConfirmed`, `BobRecvDM1` all reachable). |
| `gate_d_d2b_fs.pv` | Forward Secrecy of DM0 and DM1 after `phase 1` compromise of `(skA, skB, spkB_sk)` (assuming erased OPK & ephemeral ratchet keys). | Yes (`BobRecvDM0`, `BobRecvDM1` reachable). |
| `gate_d_d2b_pcs.pv` | In the modeled schedule, exposure of `rk0` makes DM0 available to the adversary. DM1 secrecy and injective authentication hold after the modeled uncompromised turn. | Yes (`BobRecvDM1` reachable and DM0 exposure confirmed). |
| `gate_d_d2b_kci.pv` | Key Compromise Impersonation resistance: full leak of responder `(skB, spkB_sk, opkB_sk)` does not allow attacker to impersonate honest initiator Alice to Bob. | Yes (`BobAcceptInit` reachable). |

The companion `gate_d_d2b.spthy` file is outside this ProVerif run. The [separate Tamarin harness](../../native/tools/verify_tamarin.sh) specifies seven recovery, preview and veto models with 37 expected positive verdicts and two expected negative controls. It does not invoke the D2b model. This log provides no D2b Tamarin execution evidence.

### Mandatory Honesty Limits
1. **Symbolic Dolev-Yao vs. Computational/QROM:** ProVerif verifies symbolic protocol structure under idealized cryptographic primitives. It does **not** establish concrete QROM reduction tightness, side-channel resistance, constant-time behavior, or C++ implementation memory safety.
2. **P8 is outside scope.** The signed setup exposes handshake participation. Ordinary messages use symmetric authentication. The results above do not prove the P7 authorship non-transferability goal.
3. **Production activation still gated:** Automated ProVerif CI verification is a required prerequisite, **not** a substitute for independent external cryptographic and systems review.
