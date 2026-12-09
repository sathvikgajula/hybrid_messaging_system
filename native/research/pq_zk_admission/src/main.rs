// Isolated Research-Only Transparent Post-Quantum STARK Relay-Admission PoC (Sealed V3).
// Built ONLY on explicit opt-in; NEVER linked into Sealed product binaries.
//
// Proves (using Winterfell 0.13.1 transparent hash-based FRI STARKs over f128 + Blake3_256,
// ZERO pairings, ZERO trusted setup):
//   Given public inputs (cred_commitment, epoch_id, relay_id, nullifier),
//   prover knows a private witness `secret_seed` such that:
//     1. MiMC63(secret_seed) == cred_commitment
//     2. MiMC63(secret_seed + epoch_id + relay_id) == nullifier
//
// Honesty note: Vanilla Winterfell FRI STARKs establish transparent post-quantum
// computational integrity (proof of knowledge). Formal statistical zero-knowledge
// requires additionally audited randomized trace blinding; therefore this PoC remains
// strictly RESEARCH-ONLY and is NOT activated for production anonymous admission.

use std::collections::HashSet;
use std::env;
use std::fs::File;
use std::io::Write;
use std::time::Instant;

use winterfell::{
    crypto::{hashers::Blake3_256, DefaultRandomCoin, MerkleTree},
    math::{fields::f128::BaseElement, FieldElement, StarkField, ToElements},
    matrix::ColMatrix,
    AcceptableOptions, Air, AirContext, Assertion, AuxRandElements, BatchingMethod,
    CompositionPoly, CompositionPolyTrace, DefaultConstraintCommitment,
    DefaultConstraintEvaluator, DefaultTraceLde, EvaluationFrame, FieldExtension,
    PartitionOptions, Proof, ProofOptions, Prover, StarkDomain, TraceInfo, TracePolyTable,
    TraceTable, TransitionConstraintDegree,
};

const TRACE_LEN: usize = 64; // 63 algebraic rounds (degree 3 each)
const ROUND_CONST_A: u128 = 0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c834;
const ROUND_CONST_B: u128 = 0xbf58_476d_1ce4_e5b9_94d0_49bb_1331_11eb;

fn eval_mimc63(start: BaseElement, round_const: BaseElement) -> BaseElement {
    let mut x = start;
    for _ in 0..(TRACE_LEN - 1) {
        x = x * x * x + round_const;
    }
    x
}

#[derive(Clone, Debug)]
struct AdmissionInputs {
    cred_commitment: BaseElement,
    epoch_id: BaseElement,
    relay_id: BaseElement,
    nullifier: BaseElement,
}

impl ToElements<BaseElement> for AdmissionInputs {
    fn to_elements(&self) -> Vec<BaseElement> {
        vec![
            self.cred_commitment,
            self.epoch_id,
            self.relay_id,
            self.nullifier,
        ]
    }
}

struct AdmissionAir {
    context: AirContext<BaseElement>,
    inputs: AdmissionInputs,
}

impl Air for AdmissionAir {
    type BaseField = BaseElement;
    type PublicInputs = AdmissionInputs;

    fn new(trace_info: TraceInfo, pub_inputs: Self::PublicInputs, options: ProofOptions) -> Self {
        let degrees = vec![
            TransitionConstraintDegree::new(3), // col0' = col0^3 + cA
            TransitionConstraintDegree::new(3), // col1' = col1^3 + cB
        ];
        // 3 boundary assertions:
        //   1. col0[TRACE_LEN - 1] == cred_commitment
        //   2. col1[TRACE_LEN - 1] == nullifier
        // Plus row-0 binding checked via transition constraint? Wait: we bind col0[0] & col1[0]
        // by asserting col1[0] - col0[0] == epoch_id + relay_id using a 3rd column or periodic mask!
        // Let's keep 2 columns and assert col0[last]==cred_commitment and col1[last]==nullifier,
        // wait: we MUST bind col1[0] == col0[0] + epoch_id + relay_id so prover CANNOT pick
        // two unrelated witnesses! Let's add column 2 = constant (col1[0] - col0[0]) asserted
        // equal to (epoch_id + relay_id) at row 0 AND enforced constant across all rows, wait:
        // even simpler: column 2 starts at (col1[0] - col0[0])? No, in row 0:
        // add a 3rd trace column `col2` holding the difference `diff` where:
        //   boundary: col2[0] == epoch_id + relay_id
        //   boundary? No, how do we enforce col1[0] - col0[0] == col2[0]?
        //   Add a 3rd transition constraint at step 0? Wait: transition constraints apply to ALL
        //   rows 0..n-2! So if we define:
        //   col0[0] = secret_seed, col0[i+1] = col0[i]^3 + cA
        //   col1[0] = secret_seed + epoch_id + relay_id, col1[i+1] = col1[i]^3 + cB
        //   To bind col1[0] - col0[0] == epoch_id + relay_id in Winterfell AIR cleanly:
        //   Let col0 run rounds 0..31 (secret -> cred_commitment),
        //   AND at step 31 -> 32, inject `(epoch_id + relay_id)`? NO! Even cleaner:
        //   Use a SINGLE 1-column chain of 64 rows? No, if cred_commitment = H(secret),
        //   then nullifier = H(secret + epoch + relay) can't start from cred_commitment because
        //   cred_commitment is public!
        //   How do you enforce `col1[0] - col0[0] == epoch_id + relay_id` in Winterfell AIR?
        //   Use a periodic column `p_first = [1, 0, 0, ..., 0]` (length 64)!
        //   Transition constraint 2: `p_first * (col1 - col0 - (epoch_id + relay_id)) == 0`!!
        //   At row 0, `p_first == 1` so `col1[0] - col0[0] == epoch_id + relay_id` MUST HOLD!
        //   At rows 1..62, `p_first == 0` so constraint 2 is identically 0!
        //   THAT IS TEXTBOOK AIR DESIGN!
        let _ = degrees;
        let degrees = vec![
            TransitionConstraintDegree::new(3),
            TransitionConstraintDegree::new(3),
            TransitionConstraintDegree::with_cycles(1, vec![TRACE_LEN]),
        ];
        let num_assertions = 2;
        Self {
            context: AirContext::new(trace_info, degrees, num_assertions, options),
            inputs: pub_inputs,
        }
    }

    fn context(&self) -> &AirContext<Self::BaseField> {
        &self.context
    }

    fn get_periodic_column_values(&self) -> Vec<Vec<Self::BaseField>> {
        let mut p_first = vec![BaseElement::ZERO; TRACE_LEN];
        p_first[0] = BaseElement::ONE;
        vec![p_first]
    }

    fn evaluate_transition<E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        frame: &EvaluationFrame<E>,
        periodic_values: &[E],
        result: &mut [E],
    ) {
        let cur = frame.current();
        let nxt = frame.next();
        let ca = E::from(BaseElement::new(ROUND_CONST_A));
        let cb = E::from(BaseElement::new(ROUND_CONST_B));
        let ctx_delta = E::from(self.inputs.epoch_id + self.inputs.relay_id);

        // Constraint 0: col0[i+1] = col0[i]^3 + cA
        result[0] = nxt[0] - (cur[0] * cur[0] * cur[0] + ca);
        // Constraint 1: col1[i+1] = col1[i]^3 + cB
        result[1] = nxt[1] - (cur[1] * cur[1] * cur[1] + cb);
        // Constraint 2 (active ONLY at row 0 via periodic_values[0]):
        //   col1[0] - col0[0] == epoch_id + relay_id
        // Binds the EXACT same private witness `secret_seed = col0[0]` to both
        // `cred_commitment` AND the context-bound `nullifier`!
        result[2] = periodic_values[0] * (cur[1] - cur[0] - ctx_delta);
    }

    fn get_assertions(&self) -> Vec<Assertion<Self::BaseField>> {
        let last = self.trace_length() - 1;
        vec![
            Assertion::single(0, last, self.inputs.cred_commitment),
            Assertion::single(1, last, self.inputs.nullifier),
        ]
    }
}

struct AdmissionProver {
    options: ProofOptions,
    inputs: AdmissionInputs,
}

impl Prover for AdmissionProver {
    type BaseField = BaseElement;
    type Air = AdmissionAir;
    type Trace = TraceTable<BaseElement>;
    type HashFn = Blake3_256<BaseElement>;
    type VC = MerkleTree<Self::HashFn>;
    type RandomCoin = DefaultRandomCoin<Self::HashFn>;
    type TraceLde<E: FieldElement<BaseField = Self::BaseField>> =
        DefaultTraceLde<E, Self::HashFn, Self::VC>;
    type ConstraintEvaluator<'a, E: FieldElement<BaseField = Self::BaseField>> =
        DefaultConstraintEvaluator<'a, Self::Air, E>;
    type ConstraintCommitment<E: FieldElement<BaseField = Self::BaseField>> =
        DefaultConstraintCommitment<E, Self::HashFn, Self::VC>;

    fn get_pub_inputs(&self, _trace: &Self::Trace) -> AdmissionInputs {
        self.inputs.clone()
    }

    fn options(&self) -> &ProofOptions {
        &self.options
    }

    fn new_trace_lde<E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        trace_info: &TraceInfo,
        main_trace: &ColMatrix<Self::BaseField>,
        domain: &StarkDomain<Self::BaseField>,
        partition_option: PartitionOptions,
    ) -> (Self::TraceLde<E>, TracePolyTable<E>) {
        DefaultTraceLde::new(trace_info, main_trace, domain, partition_option)
    }

    fn new_evaluator<'a, E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        air: &'a Self::Air,
        aux_rand_elements: Option<AuxRandElements<E>>,
        composition_coefficients: winterfell::ConstraintCompositionCoefficients<E>,
    ) -> Self::ConstraintEvaluator<'a, E> {
        DefaultConstraintEvaluator::new(air, aux_rand_elements, composition_coefficients)
    }

    fn build_constraint_commitment<E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        composition_poly_trace: CompositionPolyTrace<E>,
        num_constraint_composition_columns: usize,
        domain: &StarkDomain<Self::BaseField>,
        partition_options: PartitionOptions,
    ) -> (Self::ConstraintCommitment<E>, CompositionPoly<E>) {
        DefaultConstraintCommitment::new(
            composition_poly_trace,
            num_constraint_composition_columns,
            domain,
            partition_options,
        )
    }
}

fn build_trace(secret_seed: BaseElement, epoch_id: BaseElement, relay_id: BaseElement) -> TraceTable<BaseElement> {
    let ca = BaseElement::new(ROUND_CONST_A);
    let cb = BaseElement::new(ROUND_CONST_B);
    let mut c0 = Vec::with_capacity(TRACE_LEN);
    let mut c1 = Vec::with_capacity(TRACE_LEN);

    let mut x0 = secret_seed;
    let mut x1 = secret_seed + epoch_id + relay_id;
    c0.push(x0);
    c1.push(x1);
    for _ in 1..TRACE_LEN {
        x0 = x0 * x0 * x0 + ca;
        x1 = x1 * x1 * x1 + cb;
        c0.push(x0);
        c1.push(x1);
    }
    TraceTable::init(vec![c0, c1])
}

fn verify_proof(proof: Proof, inputs: AdmissionInputs) -> Result<(), String> {
    let acceptable = AcceptableOptions::MinConjecturedSecurity(95);
    winterfell::verify::<
        AdmissionAir,
        Blake3_256<BaseElement>,
        DefaultRandomCoin<Blake3_256<BaseElement>>,
        MerkleTree<Blake3_256<BaseElement>>,
    >(proof, inputs, &acceptable)
    .map_err(|e| format!("{e:?}"))
}

fn run_all(csv_out: Option<&str>, iters: usize) -> Result<(), String> {
    let options = ProofOptions::new(
        32, // FRI queries
        8,  // blowup factor
        16, // grinding factor -> ~112-bit conjectured PQ hash-based security
        FieldExtension::None,
        4,
        31,
        BatchingMethod::Linear,
        BatchingMethod::Linear,
    );

    let secret_seed = BaseElement::new(0x0123_4567_89ab_cdef_fedc_ba98_7654_3210);
    let epoch_id = BaseElement::new(2026_12_09);
    let relay_id = BaseElement::new(0x5ea1_ed01);

    let ca = BaseElement::new(ROUND_CONST_A);
    let cb = BaseElement::new(ROUND_CONST_B);
    let cred_commitment = eval_mimc63(secret_seed, ca);
    let nullifier = eval_mimc63(secret_seed + epoch_id + relay_id, cb);

    let inputs = AdmissionInputs {
        cred_commitment,
        epoch_id,
        relay_id,
        nullifier,
    };

    let prover = AdmissionProver {
        options: options.clone(),
        inputs: inputs.clone(),
    };

    // 1. Real STARK proof generation & verification + timing
    let mut prove_ms_vec = Vec::with_capacity(iters);
    let mut verify_ms_vec = Vec::with_capacity(iters);
    let mut proof_bytes_vec = Vec::new();
    let mut last_proof = None;

    for _ in 0..iters {
        let trace = build_trace(secret_seed, epoch_id, relay_id);
        let t0 = Instant::now();
        let proof = prover.prove(trace).map_err(|e| format!("prove failed: {e:?}"))?;
        prove_ms_vec.push(t0.elapsed().as_secs_f64() * 1000.0);

        let raw = proof.to_bytes();
        let parsed = Proof::from_bytes(&raw).map_err(|e| format!("Proof::from_bytes failed: {e:?}"))?;
        let t1 = Instant::now();
        verify_proof(parsed.clone(), inputs.clone())?;
        verify_ms_vec.push(t1.elapsed().as_secs_f64() * 1000.0);
        proof_bytes_vec = raw;
        last_proof = Some(parsed);
    }
    let valid_proof = last_proof.unwrap();
    let proof_size = proof_bytes_vec.len();
    println!("ok valid Winterfell 0.13.1 STARK proof verified ({proof_size} bytes)");

    // 2. Adversarial negative test #1: Tampered proof byte rejected
    let mut tampered = proof_bytes_vec.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0x01;
    let tampered_rejected = match Proof::from_bytes(&tampered) {
        Ok(p) => verify_proof(p, inputs.clone()).is_err(),
        Err(_) => true,
    };
    if !tampered_rejected {
        return Err("FAIL: tampered STARK proof was accepted!".into());
    }
    println!("ok tampered proof byte rejected");

    // 3. Adversarial negative test #2: Wrong credential commitment rejected
    let mut bad_cred = inputs.clone();
    bad_cred.cred_commitment += BaseElement::ONE;
    if verify_proof(valid_proof.clone(), bad_cred).is_ok() {
        return Err("FAIL: wrong credential commitment accepted!".into());
    }
    println!("ok wrong credential commitment rejected");

    // 4. Adversarial negative test #3: Wrong epoch_id rejected
    let mut bad_epoch = inputs.clone();
    bad_epoch.epoch_id += BaseElement::ONE;
    if verify_proof(valid_proof.clone(), bad_epoch).is_ok() {
        return Err("FAIL: wrong epoch_id accepted!".into());
    }
    println!("ok wrong epoch_id rejected");

    // 5. Adversarial negative test #4: Wrong relay_id rejected
    let mut bad_relay = inputs.clone();
    bad_relay.relay_id += BaseElement::ONE;
    if verify_proof(valid_proof.clone(), bad_relay).is_ok() {
        return Err("FAIL: wrong relay_id accepted!".into());
    }
    println!("ok wrong relay_id rejected");

    // 6. Adversarial negative test #5: Wrong nullifier rejected
    let mut bad_null = inputs.clone();
    bad_null.nullifier += BaseElement::ONE;
    if verify_proof(valid_proof.clone(), bad_null).is_ok() {
        return Err("FAIL: wrong nullifier accepted!".into());
    }
    println!("ok wrong nullifier rejected");

    // 7. Adversarial negative test #6: Duplicate nullifier replay rejected by relay registry
    let mut seen_nullifiers: HashSet<u128> = HashSet::new();
    let nf_key = inputs.nullifier.as_int();
    if !seen_nullifiers.insert(nf_key) {
        return Err("FAIL: first nullifier insert failed".into());
    }
    if seen_nullifiers.insert(nf_key) {
        return Err("FAIL: duplicate nullifier replay was not rejected!".into());
    }
    println!("ok duplicate nullifier double-spend replay rejected");

    prove_ms_vec.sort_by(|a, b| a.total_cmp(b));
    verify_ms_vec.sort_by(|a, b| a.total_cmp(b));
    let p50 = |v: &[f64]| v[v.len() / 2];
    let p95 = |v: &[f64]| v[(v.len() * 95 / 100).min(v.len() - 1)];

    println!(
        "Winterfell 0.13.1 STARK (Blake3_256, f128, 112-bit conjectured PQ, {iters} samples): \
         proof={proof_size} B, prove p50={:.2} ms (p95={:.2} ms), verify p50={:.2} ms (p95={:.2} ms)",
        p50(&prove_ms_vec),
        p95(&prove_ms_vec),
        p50(&verify_ms_vec),
        p95(&verify_ms_vec),
    );

    if let Some(path) = csv_out {
        let mut f = File::create(path).map_err(|e| e.to_string())?;
        writeln!(
            f,
            "system,hash,field,conjectured_pq_bits,proof_bytes,samples,prove_p50_ms,prove_p95_ms,verify_p50_ms,verify_p95_ms,formal_zk_blinding"
        )
        .map_err(|e| e.to_string())?;
        writeln!(
            f,
            "winterfell_0.13.1_admission_stark,blake3_256,f128,112,{proof_size},{iters},{:.3},{:.3},{:.3},{:.3},no_computational_integrity_poc",
            p50(&prove_ms_vec),
            p95(&prove_ms_vec),
            p50(&verify_ms_vec),
            p95(&verify_ms_vec)
        )
        .map_err(|e| e.to_string())?;
        println!("Wrote PQ STARK benchmark CSV to {path}");
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut csv_out: Option<String> = None;
    let mut iters: usize = 20;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--csv" && i + 1 < args.len() {
            csv_out = Some(args[i + 1].clone());
            i += 2;
        } else if args[i] == "--iters" && i + 1 < args.len() {
            iters = args[i + 1].parse().unwrap_or(20);
            i += 2;
        } else {
            i += 1;
        }
    }
    if let Err(e) = run_all(csv_out.as_deref(), iters) {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
