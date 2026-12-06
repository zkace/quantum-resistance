//! ZK-ACE STARK v2 AIR — True Zero-Knowledge, 256-Bit Secret, Zero Dummy Columns.
//!
//! Fixes all v1 AIR flaws:
//! 1. Full 256-bit secret entropy: 4 Goldilocks elements `REV[0..4]` -> 128-bit PQ against Grover
//!    (v1 had only 2 elements = 128-bit classical / 64-bit PQ).
//! 2. True Zero-Knowledge blinding: `TRACE_LENGTH = 128` = 32 Poseidon2 rows + 96 CSPRNG blinding
//!    rows per column (exceeds max revealed query evaluations, defeating Lagrange key extraction).
//! 3. Zero unconstrained dummy columns: `TRACE_WIDTH = 8` (removed v1's 12 useless context cols).
//! 4. Chain-agnostic `id_com = Poseidon2_8([REV_0, REV_1, REV_2, REV_3, 0, 0, 0, 0])[0..4]`
//!    so the same vault address works across all EVM chains, while `zkNonce`, `chainId`,
//!    `messageHash`, and `mode` (ERC-4337 vs EIP-1271) are bound in the Fiat-Shamir public inputs
//!    and checked on-chain by `StarkVerifierV2`.

use winterfell::{
    math::{fields::f64::BaseElement, FieldElement, ToElements},
    Air, AirContext, Assertion, EvaluationFrame, ProofOptions, TraceInfo,
    TransitionConstraintDegree,
};

use crate::poseidon2::{
    external_final_constants, external_initial_constants, internal_constants, internal_diag,
    POSEIDON2_TRACE_LEN, POSEIDON2_WIDTH,
};

// ---------- Public Inputs ----------

/// Public inputs for the ZK-ACE STARK v2 statement (11 Goldilocks elements).
///
/// Layout:
///   [0..4]  id_com        Poseidon2 digest of [REV_0..3, 0, 0, 0, 0] (4 elements)
///   [4]     zk_nonce      account-local replay-prevention nonce (0 for EIP-1271)
///   [5]     chain_id      block.chainid (cross-chain domain separation)
///   [6..10] message_hash  ERC-4337 userOpHash or domain-separated EIP-1271 digest (4 limbs)
///   [10]    mode          0 = ERC-4337 UserOp, 1 = EIP-1271 off-chain signature
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZkAcePublicInputs {
    pub id_com: [BaseElement; 4],
    pub nonce: BaseElement,
    pub domain: BaseElement,
    pub user_op_hash: [BaseElement; 4],
    pub mode: BaseElement,
}

impl ToElements<BaseElement> for ZkAcePublicInputs {
    fn to_elements(&self) -> Vec<BaseElement> {
        let mut v = Vec::with_capacity(NUM_PUB_INPUTS);
        v.extend_from_slice(&self.id_com);
        v.push(self.nonce);
        v.push(self.domain);
        v.extend_from_slice(&self.user_op_hash);
        v.push(self.mode);
        v
    }
}

pub const TRACE_WIDTH: usize = POSEIDON2_WIDTH; // 8 columns
pub const TRACE_LENGTH: usize = 128; // 32 Poseidon2 rows + 96 CSPRNG blinding rows
pub const POSEIDON2_FINAL_ROW: usize = POSEIDON2_TRACE_LEN - 1; // row 31
pub const NUM_PUB_INPUTS: usize = 11;
pub const NUM_TRANSITION_CONSTRAINTS: usize = POSEIDON2_WIDTH; // 8
pub const NUM_BOUNDARY_ASSERTIONS: usize = 8; // 4 capacity zeros at row 0 + 4 digest outputs at row 31
pub const NUM_CONSTRAINT_COMPOSITION_COLUMNS: usize = 7;

pub const MODE_USEROP: u64 = 0;
pub const MODE_EIP1271: u64 = 1;

const PERIODIC_LINEAR_SELECTOR: usize = 0;
const PERIODIC_EXTERNAL_SELECTOR: usize = 1;
const PERIODIC_INTERNAL_SELECTOR: usize = 2;
const PERIODIC_RC_START: usize = 3;
pub const NUM_PERIODIC_COLUMNS: usize = PERIODIC_RC_START + POSEIDON2_WIDTH; // 11

// ---------- AIR ----------

pub struct ZkAceAir {
    context: AirContext<BaseElement>,
    public_inputs: ZkAcePublicInputs,
}

impl Air for ZkAceAir {
    type BaseField = BaseElement;
    type PublicInputs = ZkAcePublicInputs;

    fn new(trace_info: TraceInfo, pub_inputs: Self::PublicInputs, options: ProofOptions) -> Self {
        let cycles = vec![TRACE_LENGTH];
        let degrees = vec![TransitionConstraintDegree::with_cycles(7, cycles); POSEIDON2_WIDTH];
        let context = AirContext::new(trace_info, degrees, NUM_BOUNDARY_ASSERTIONS, options);

        Self {
            context,
            public_inputs: pub_inputs,
        }
    }

    fn evaluate_transition<E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        frame: &EvaluationFrame<E>,
        periodic_values: &[E],
        result: &mut [E],
    ) {
        let current = frame.current();
        let next = frame.next();

        let linear_selector = periodic_values[PERIODIC_LINEAR_SELECTOR];
        let external_selector = periodic_values[PERIODIC_EXTERNAL_SELECTOR];
        let internal_selector = periodic_values[PERIODIC_INTERNAL_SELECTOR];
        // Active is 1 on rows 0..30 (Poseidon2 transitions) and 0 on rows 31..127 (blinding rows).
        let active = linear_selector + external_selector + internal_selector;

        let mut linear_state = copy_state(current);
        external_linear_layer(&mut linear_state);

        let mut external_state = copy_state(current);
        for i in 0..POSEIDON2_WIDTH {
            external_state[i] = exp7(current[i] + periodic_values[PERIODIC_RC_START + i]);
        }
        external_linear_layer(&mut external_state);

        let mut internal_state = copy_state(current);
        internal_state[0] = exp7(current[0] + periodic_values[PERIODIC_RC_START]);
        internal_linear_layer(&mut internal_state);

        for i in 0..POSEIDON2_WIDTH {
            let expected = linear_selector * linear_state[i]
                + external_selector * external_state[i]
                + internal_selector * internal_state[i];
            result[i] = active * next[i] - expected;
        }
    }

    fn get_assertions(&self) -> Vec<Assertion<Self::BaseField>> {
        let pi = &self.public_inputs;
        let mut assertions = Vec::with_capacity(NUM_BOUNDARY_ASSERTIONS);

        // Initial sponge state at row 0: [REV_0, REV_1, REV_2, REV_3, 0, 0, 0, 0].
        // Capacity lanes 4..7 MUST be zero.
        for col in 4..POSEIDON2_WIDTH {
            assertions.push(Assertion::single(col, 0, BaseElement::ZERO));
        }

        // Final digest at row 31 is the first 4 lanes of the Poseidon2 state.
        for i in 0..4 {
            assertions.push(Assertion::single(i, POSEIDON2_FINAL_ROW, pi.id_com[i]));
        }

        assertions
    }

    fn get_periodic_column_values(&self) -> Vec<Vec<Self::BaseField>> {
        periodic_columns()
    }

    fn context(&self) -> &AirContext<Self::BaseField> {
        &self.context
    }
}

pub fn periodic_columns() -> Vec<Vec<BaseElement>> {
    let mut columns = vec![vec![BaseElement::ZERO; TRACE_LENGTH]; NUM_PERIODIC_COLUMNS];
    let initial = external_initial_constants();
    let internal = internal_constants();
    let final_rounds = external_final_constants();

    // Row 0 -> Row 1: initial external linear layer
    columns[PERIODIC_LINEAR_SELECTOR][0] = BaseElement::ONE;

    // Rows 1..=4 -> Rows 2..=5: 4 initial external rounds
    for round in 0..4 {
        let row = 1 + round;
        columns[PERIODIC_EXTERNAL_SELECTOR][row] = BaseElement::ONE;
        for lane in 0..POSEIDON2_WIDTH {
            columns[PERIODIC_RC_START + lane][row] = initial[round][lane];
        }
    }

    // Rows 5..=26 -> Rows 6..=27: 22 internal rounds
    for (round, rc) in internal.iter().copied().enumerate() {
        let row = 5 + round;
        columns[PERIODIC_INTERNAL_SELECTOR][row] = BaseElement::ONE;
        columns[PERIODIC_RC_START][row] = rc;
    }

    // Rows 27..=30 -> Rows 28..=31: 4 final external rounds
    for round in 0..4 {
        let row = 27 + round;
        columns[PERIODIC_EXTERNAL_SELECTOR][row] = BaseElement::ONE;
        for lane in 0..POSEIDON2_WIDTH {
            columns[PERIODIC_RC_START + lane][row] = final_rounds[round][lane];
        }
    }

    // Rows 31..128 remain all zero -> transition constraints vanish identically on blinding rows!
    columns
}

fn copy_state<E: FieldElement<BaseField = BaseElement>>(state: &[E]) -> [E; POSEIDON2_WIDTH] {
    core::array::from_fn(|i| state[i])
}

fn exp7<E: FieldElement<BaseField = BaseElement>>(x: E) -> E {
    let x2 = x.square();
    let x4 = x2.square();
    x4 * x2 * x
}

fn external_linear_layer<E: FieldElement<BaseField = BaseElement>>(
    state: &mut [E; POSEIDON2_WIDTH],
) {
    for chunk_start in [0usize, 4] {
        let x0 = state[chunk_start];
        let x1 = state[chunk_start + 1];
        let x2 = state[chunk_start + 2];
        let x3 = state[chunk_start + 3];

        let t01 = x0 + x1;
        let t23 = x2 + x3;
        let t0123 = t01 + t23;
        let t01123 = t0123 + x1;
        let t01233 = t0123 + x3;

        state[chunk_start + 3] = t01233 + x0.double();
        state[chunk_start + 1] = t01123 + x2.double();
        state[chunk_start] = t01123 + t01;
        state[chunk_start + 2] = t01233 + t23;
    }

    let sums = [
        state[0] + state[4],
        state[1] + state[5],
        state[2] + state[6],
        state[3] + state[7],
    ];
    for i in 0..POSEIDON2_WIDTH {
        state[i] += sums[i % 4];
    }
}

fn internal_linear_layer<E: FieldElement<BaseField = BaseElement>>(
    state: &mut [E; POSEIDON2_WIDTH],
) {
    let diag = internal_diag();
    let sum = state
        .iter()
        .copied()
        .fold(E::ZERO, |acc, value| acc + value);
    for i in 0..POSEIDON2_WIDTH {
        state[i] = state[i] * E::from(diag[i]) + sum;
    }
}
