//! ZK-ACE STARK v2 Prover — True Zero-Knowledge with 256-Bit Secret & CSPRNG Blinding.

use winterfell::{
    math::{fields::f64::BaseElement, FieldElement, StarkField},
    matrix::ColMatrix,
    AuxRandElements, BatchingMethod, CompositionPoly, CompositionPolyTrace,
    ConstraintCompositionCoefficients, DefaultConstraintCommitment, DefaultConstraintEvaluator,
    DefaultTraceLde, PartitionOptions, ProofOptions, Prover, StarkDomain, TraceInfo,
    TracePolyTable, TraceTable,
};
use zeroize::Zeroize;

use crate::air::{
    ZkAceAir, ZkAcePublicInputs, POSEIDON2_FINAL_ROW, TRACE_LENGTH, TRACE_WIDTH,
};
use crate::poseidon2::{poseidon2_hash_full, poseidon2_permutation_trace, POSEIDON2_TRACE_LEN};

/// Private 256-bit witness for ZK-ACE STARK v2 (4 Goldilocks elements).
/// Zeroized automatically on Drop; no Clone/Debug to prevent secret leakage.
pub struct ZkAceWitness {
    rev_raw: [u64; 4],
    pub domain: BaseElement,
    pub nonce: BaseElement,
    pub mode: BaseElement,
}

impl Drop for ZkAceWitness {
    fn drop(&mut self) {
        self.rev_raw.zeroize();
    }
}

impl ZkAceWitness {
    /// Construct from 4 canonical Goldilocks secret limbs (256-bit preimage -> 128-bit PQ security).
    pub fn new(rev: [BaseElement; 4], domain: u64, nonce: u64, mode: u64) -> Self {
        Self {
            rev_raw: [
                rev[0].as_int(),
                rev[1].as_int(),
                rev[2].as_int(),
                rev[3].as_int(),
            ],
            domain: BaseElement::new(domain),
            nonce: BaseElement::new(nonce),
            mode: BaseElement::new(mode),
        }
    }

    /// Construct from 32-byte secret key material (e.g. PBKDF2 output).
    /// Each 8-byte BE chunk is reduced into Goldilocks (full 256-bit entropy preserved).
    pub fn from_secret_bytes(secret: &[u8; 32], domain: u64, nonce: u64, mode: u64) -> Self {
        let rev = secret_bytes_to_elements(secret);
        Self::new(rev, domain, nonce, mode)
    }

    pub fn rev_elements(&self) -> [BaseElement; 4] {
        [
            BaseElement::new(self.rev_raw[0]),
            BaseElement::new(self.rev_raw[1]),
            BaseElement::new(self.rev_raw[2]),
            BaseElement::new(self.rev_raw[3]),
        ]
    }
}

/// Convert 32 secret bytes into 4 canonical Goldilocks field elements (preserving all 256 bits).
pub fn secret_bytes_to_elements(bytes: &[u8; 32]) -> [BaseElement; 4] {
    [
        BaseElement::new(u64::from_be_bytes(bytes[0..8].try_into().unwrap())),
        BaseElement::new(u64::from_be_bytes(bytes[8..16].try_into().unwrap())),
        BaseElement::new(u64::from_be_bytes(bytes[16..24].try_into().unwrap())),
        BaseElement::new(u64::from_be_bytes(bytes[24..32].try_into().unwrap())),
    ]
}

/// Compute chain-agnostic 256-bit identity commitment:
/// id_com = Poseidon2_8([REV_0, REV_1, REV_2, REV_3, 0, 0, 0, 0])[0..4].
pub fn derive_id_commitment(rev: &[BaseElement; 4]) -> [BaseElement; 4] {
    poseidon2_hash_full(rev)
}

/// Compute public inputs from witness and 32-byte message hash limbs.
pub fn compute_public_inputs(
    witness: &ZkAceWitness,
    user_op_hash: [BaseElement; 4],
) -> ZkAcePublicInputs {
    let rev = witness.rev_elements();
    let id_com = derive_id_commitment(&rev);

    ZkAcePublicInputs {
        id_com,
        nonce: witness.nonce,
        domain: witness.domain,
        user_op_hash,
        mode: witness.mode,
    }
}

/// Sample a uniform Goldilocks element from OS/browser CSPRNG via rejection sampling.
fn random_goldilocks_element() -> BaseElement {
    let modulus = BaseElement::MODULUS;
    let mut buf = [0u8; 8];
    loop {
        getrandom::getrandom(&mut buf).expect("CSPRNG failure while blinding STARK trace");
        let val = u64::from_le_bytes(buf);
        if val < modulus {
            return BaseElement::new(val);
        }
    }
}

// ---------- Prover ----------

pub struct ZkAceProver {
    options: ProofOptions,
    public_inputs: ZkAcePublicInputs,
}

impl ZkAceProver {
    pub fn new(options: ProofOptions, public_inputs: ZkAcePublicInputs) -> Self {
        Self {
            options,
            public_inputs,
        }
    }

    /// Build the 8-column x 128-row true-ZK execution trace:
    /// - Rows 0..32: Poseidon2_8 permutation of [REV_0..3, 0, 0, 0, 0]
    /// - Rows 32..128: 96 fresh CSPRNG uniform random Goldilocks rows per column
    pub fn build_trace(&self, witness: &ZkAceWitness) -> TraceTable<BaseElement> {
        let mut trace = TraceTable::new(TRACE_WIDTH, TRACE_LENGTH);
        let rev = witness.rev_elements();

        let mut rows = poseidon2_permutation_trace([
            rev[0],
            rev[1],
            rev[2],
            rev[3],
            BaseElement::ZERO,
            BaseElement::ZERO,
            BaseElement::ZERO,
            BaseElement::ZERO,
        ]);

        // Pre-sample 96 uniform CSPRNG blinding rows (8 * 96 = 768 field elements)
        let mut blind_rows = [[BaseElement::ZERO; TRACE_WIDTH]; TRACE_LENGTH - POSEIDON2_TRACE_LEN];
        for row in &mut blind_rows {
            for col in row.iter_mut() {
                *col = random_goldilocks_element();
            }
        }

        trace.fill(
            |state| {
                state.copy_from_slice(&rows[0]);
            },
            |step, state| {
                let next_row = step + 1;
                if next_row < POSEIDON2_TRACE_LEN {
                    state.copy_from_slice(&rows[next_row]);
                } else {
                    state.copy_from_slice(&blind_rows[next_row - POSEIDON2_TRACE_LEN]);
                }
            },
        );

        // Zeroize intermediate witness rows immediately
        for row in &mut rows {
            for elem in row.iter_mut() {
                *elem = BaseElement::ZERO;
            }
        }

        trace
    }
}

impl Prover for ZkAceProver {
    type BaseField = BaseElement;
    type Air = ZkAceAir;
    type Trace = TraceTable<BaseElement>;
    type HashFn = crate::keccak_hasher::KeccakHash;
    type VC = winterfell::crypto::MerkleTree<Self::HashFn>;
    type RandomCoin = winterfell::crypto::DefaultRandomCoin<Self::HashFn>;
    type TraceLde<E: FieldElement<BaseField = Self::BaseField>> =
        DefaultTraceLde<E, Self::HashFn, Self::VC>;
    type ConstraintCommitment<E: FieldElement<BaseField = Self::BaseField>> =
        DefaultConstraintCommitment<E, Self::HashFn, Self::VC>;
    type ConstraintEvaluator<'a, E: FieldElement<BaseField = Self::BaseField>> =
        DefaultConstraintEvaluator<'a, Self::Air, E>;

    fn get_pub_inputs(&self, trace: &Self::Trace) -> ZkAcePublicInputs {
        // Sanity check that trace matches committed id_com at row 31
        for i in 0..4 {
            assert_eq!(
                trace.get(i, POSEIDON2_FINAL_ROW),
                self.public_inputs.id_com[i],
                "trace row 31 id_com mismatch"
            );
        }
        self.public_inputs.clone()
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

    fn new_evaluator<'a, E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        air: &'a Self::Air,
        aux_rand_elements: Option<AuxRandElements<E>>,
        composition_coefficients: ConstraintCompositionCoefficients<E>,
    ) -> Self::ConstraintEvaluator<'a, E> {
        DefaultConstraintEvaluator::new(air, aux_rand_elements, composition_coefficients)
    }
}

/// Proof options for STARK v2:
/// - 36 FRI queries, blowup 16 (LDE domain 2048), 20-bit PoW grinding
/// - Quadratic Goldilocks extension
/// - FRI folding factor 4, max remainder degree 31 => 1 FRI layer + 32-coeff remainder
/// - Trace has 96 CSPRNG blinding rows > max revealed evals (2 OOD + 36 trace + 36 shifted = 74)
pub fn default_proof_options() -> ProofOptions {
    ProofOptions::new(
        36, // queries: 36 * 4 + 20 = 164 conjectured bits (92 Johnson bound)
        16, // blowup factor (LDE = 128 * 16 = 2048)
        20, // grinding factor (20-bit PoW)
        winterfell::FieldExtension::Quadratic,
        4,  // FRI folding factor = 4 (1 folding layer: 2048 -> 512)
        31, // FRI max remainder poly degree = 31 (32 coeffs = 512 B)
        BatchingMethod::Linear,
        BatchingMethod::Linear,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::air::MODE_USEROP;
    use winterfell::Trace as _;

    fn test_witness() -> (ZkAceWitness, ZkAcePublicInputs) {
        let secret = [0x42u8; 32];
        let witness = ZkAceWitness::from_secret_bytes(&secret, 42161, 0, MODE_USEROP);
        let tx_hash = [
            BaseElement::new(0xAAAA_BBBB_CCCC_DDDDu64),
            BaseElement::new(0x1111_2222_3333_4444u64),
            BaseElement::new(0x5555_6666_7777_8888u64),
            BaseElement::new(0x9999_0000_AAAA_BBBBu64),
        ];
        let public_inputs = compute_public_inputs(&witness, tx_hash);
        (witness, public_inputs)
    }

    #[test]
    fn build_trace_succeeds_and_is_randomized() {
        let (witness, public_inputs) = test_witness();
        let prover = ZkAceProver::new(default_proof_options(), public_inputs);
        let t1 = prover.build_trace(&witness);
        let t2 = prover.build_trace(&witness);
        assert_eq!(t1.width(), TRACE_WIDTH);
        assert_eq!(t1.length(), TRACE_LENGTH);
        // Active Poseidon2 rows are identical
        assert_eq!(t1.get(0, 0), t2.get(0, 0));
        assert_eq!(t1.get(0, 31), t2.get(0, 31));
        // Blinding rows 32..128 MUST be distinct random values
        assert_ne!(t1.get(0, 32), t2.get(0, 32));
        assert_ne!(t1.get(0, 127), t2.get(0, 127));
    }

    #[test]
    fn prove_and_verify_v2_native() {
        let (witness, public_inputs) = test_witness();
        let prover = ZkAceProver::new(default_proof_options(), public_inputs.clone());
        let trace = prover.build_trace(&witness);
        let proof = prover.prove(trace).expect("Proof generation failed");
        assert!(crate::verifier::verify_proof(&proof, &public_inputs));
    }
}
