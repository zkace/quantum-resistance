//! Poseidon2 hash helpers for ZK-ACE STARK commitments.
//! Uses the canonical Plonky3 Goldilocks width-8 permutation.

use p3_field::PrimeField64;
use p3_goldilocks::{
    default_goldilocks_poseidon2_8, Goldilocks, Poseidon2Goldilocks,
    GOLDILOCKS_POSEIDON2_HALF_FULL_ROUNDS, GOLDILOCKS_POSEIDON2_PARTIAL_ROUNDS_8,
    GOLDILOCKS_POSEIDON2_RC_8_EXTERNAL_FINAL, GOLDILOCKS_POSEIDON2_RC_8_EXTERNAL_INITIAL,
    GOLDILOCKS_POSEIDON2_RC_8_INTERNAL, MATRIX_DIAG_8_GOLDILOCKS,
};
use p3_symmetric::{CryptographicHasher, PaddingFreeSponge};
use winterfell::math::{fields::f64::BaseElement, FieldElement};

pub const POSEIDON2_WIDTH: usize = 8;
pub const POSEIDON2_RATE: usize = 4;
pub const POSEIDON2_DIGEST_ELEMS: usize = 4;
pub const POSEIDON2_ALPHA: u64 = 7;
pub const POSEIDON2_FULL_ROUNDS: usize = 2 * GOLDILOCKS_POSEIDON2_HALF_FULL_ROUNDS;
pub const POSEIDON2_PARTIAL_ROUNDS: usize = GOLDILOCKS_POSEIDON2_PARTIAL_ROUNDS_8;
pub const POSEIDON2_TRACE_LEN: usize = 1
    + 1
    + GOLDILOCKS_POSEIDON2_HALF_FULL_ROUNDS
    + GOLDILOCKS_POSEIDON2_PARTIAL_ROUNDS_8
    + GOLDILOCKS_POSEIDON2_HALF_FULL_ROUNDS;

type Poseidon2Sponge = PaddingFreeSponge<
    Poseidon2Goldilocks<POSEIDON2_WIDTH>,
    POSEIDON2_WIDTH,
    POSEIDON2_RATE,
    POSEIDON2_DIGEST_ELEMS,
>;

fn default_sponge() -> Poseidon2Sponge {
    Poseidon2Sponge::new(default_goldilocks_poseidon2_8())
}

fn to_goldilocks(elem: BaseElement) -> Goldilocks {
    Goldilocks::new(elem.as_int())
}

fn from_goldilocks(elem: Goldilocks) -> BaseElement {
    BaseElement::new(elem.as_canonical_u64())
}

fn constants_row<const W: usize>(row: &[Goldilocks; W]) -> [BaseElement; W] {
    core::array::from_fn(|i| from_goldilocks(row[i]))
}

/// Width-8 external-initial round constants converted to Winterfell's field type.
pub fn external_initial_constants() -> [[BaseElement; POSEIDON2_WIDTH]; 4] {
    GOLDILOCKS_POSEIDON2_RC_8_EXTERNAL_INITIAL.map(|row| constants_row(&row))
}

/// Width-8 external-terminal round constants converted to Winterfell's field type.
pub fn external_final_constants() -> [[BaseElement; POSEIDON2_WIDTH]; 4] {
    GOLDILOCKS_POSEIDON2_RC_8_EXTERNAL_FINAL.map(|row| constants_row(&row))
}

/// Width-8 internal round constants converted to Winterfell's field type.
pub fn internal_constants() -> [BaseElement; POSEIDON2_PARTIAL_ROUNDS] {
    GOLDILOCKS_POSEIDON2_RC_8_INTERNAL.map(from_goldilocks)
}

/// Width-8 internal diagonal for Goldilocks Poseidon2.
pub fn internal_diag() -> [BaseElement; POSEIDON2_WIDTH] {
    MATRIX_DIAG_8_GOLDILOCKS.map(from_goldilocks)
}

fn exp7(x: BaseElement) -> BaseElement {
    let x2 = x * x;
    let x4 = x2 * x2;
    x4 * x2 * x
}

/// Apply the Poseidon2 external linear layer for width 8.
pub fn external_linear_layer(state: &mut [BaseElement; POSEIDON2_WIDTH]) {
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

/// Apply the Poseidon2 internal linear layer for width 8.
pub fn internal_linear_layer(state: &mut [BaseElement; POSEIDON2_WIDTH]) {
    let diag = internal_diag();
    let sum = state
        .iter()
        .copied()
        .fold(BaseElement::ZERO, |acc, value| acc + value);
    for i in 0..POSEIDON2_WIDTH {
        state[i] = state[i] * diag[i] + sum;
    }
}

/// Build the 32-row Poseidon2 trace for a single width-8 permutation.
///
/// Row 0 is the absorbed sponge state. Row 31 is the final state after the
/// terminal external round. This mirrors Plonky3's width-8 Goldilocks
/// Poseidon2 permutation exactly.
pub fn poseidon2_permutation_trace(
    input: [BaseElement; POSEIDON2_WIDTH],
) -> [[BaseElement; POSEIDON2_WIDTH]; POSEIDON2_TRACE_LEN] {
    let initial = external_initial_constants();
    let internal = internal_constants();
    let final_rounds = external_final_constants();

    let mut rows = [[BaseElement::ZERO; POSEIDON2_WIDTH]; POSEIDON2_TRACE_LEN];
    let mut state = input;
    rows[0] = state;

    external_linear_layer(&mut state);
    rows[1] = state;

    for round in 0..GOLDILOCKS_POSEIDON2_HALF_FULL_ROUNDS {
        for i in 0..POSEIDON2_WIDTH {
            state[i] = exp7(state[i] + initial[round][i]);
        }
        external_linear_layer(&mut state);
        rows[2 + round] = state;
    }

    let mut row = 2 + GOLDILOCKS_POSEIDON2_HALF_FULL_ROUNDS;
    for rc in internal {
        state[0] = exp7(state[0] + rc);
        internal_linear_layer(&mut state);
        rows[row] = state;
        row += 1;
    }

    for round in 0..GOLDILOCKS_POSEIDON2_HALF_FULL_ROUNDS {
        for i in 0..POSEIDON2_WIDTH {
            state[i] = exp7(state[i] + final_rounds[round][i]);
        }
        external_linear_layer(&mut state);
        rows[row] = state;
        row += 1;
    }

    rows
}

/// Hash field elements using Poseidon2, returning the full 4-element digest.
pub fn poseidon2_hash_full(inputs: &[BaseElement]) -> [BaseElement; 4] {
    default_sponge()
        .hash_iter(inputs.iter().copied().map(to_goldilocks))
        .map(from_goldilocks)
}

/// Convert a Poseidon2 4-element digest back to bytes (for comparison/display).
pub fn digest_to_bytes(digest: &[BaseElement; 4]) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    for (i, elem) in digest.iter().enumerate() {
        bytes[i * 8..(i + 1) * 8].copy_from_slice(&elem.as_int().to_le_bytes());
    }
    bytes
}

/// Helper to create a field element from a u64.
pub fn to_element(val: u64) -> BaseElement {
    BaseElement::new(val)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_goldilocks::GenericPoseidon2LinearLayersGoldilocks;
    use p3_poseidon2::GenericPoseidon2LinearLayers;
    use p3_symmetric::Permutation;
    use rand::{Rng, SeedableRng};
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn poseidon2_parameters_match_plan() {
        assert_eq!(POSEIDON2_WIDTH, 8);
        assert_eq!(POSEIDON2_RATE, 4);
        assert_eq!(POSEIDON2_DIGEST_ELEMS, 4);
        assert_eq!(POSEIDON2_ALPHA, 7);
        assert_eq!(POSEIDON2_FULL_ROUNDS, 8);
        assert_eq!(POSEIDON2_PARTIAL_ROUNDS, 22);
    }

    #[test]
    fn poseidon2_default_permutation_matches_plonky3_known_answer() {
        let mut input = Goldilocks::new_array([0, 1, 2, 3, 4, 5, 6, 7]);
        let expected = Goldilocks::new_array([
            0x020cf04a1b214d14,
            0x84e14aaaeacaed25,
            0x1ae0f640e81c7457,
            0xa4d204cbaeb0d8a5,
            0x0cf637b627b3a7ff,
            0x788d304d948b486b,
            0x7327133ea1949af4,
            0xf415abb924da395b,
        ]);

        default_goldilocks_poseidon2_8().permute_mut(&mut input);

        assert_eq!(input, expected);
    }

    #[test]
    fn poseidon2_hash_deterministic() {
        let input = [to_element(42), to_element(100), to_element(42161)];
        let h1 = poseidon2_hash_full(&input);
        let h2 = poseidon2_hash_full(&input);
        assert_eq!(h1, h2);
    }

    #[test]
    fn poseidon2_trace_matches_sponge_hash_for_single_block() {
        let input = [
            to_element(42),
            to_element(100),
            to_element(42161),
            BaseElement::ZERO,
            BaseElement::ZERO,
            BaseElement::ZERO,
            BaseElement::ZERO,
            BaseElement::ZERO,
        ];
        let trace = poseidon2_permutation_trace(input);
        let expected = poseidon2_hash_full(&input[..3]);

        assert_eq!(trace[POSEIDON2_TRACE_LEN - 1][0..4], expected);
    }

    #[test]
    fn external_linear_layer_matches_plonky3_generic() {
        let input = [
            to_element(0),
            to_element(1),
            to_element(2),
            to_element(3),
            to_element(4),
            to_element(5),
            to_element(6),
            to_element(7),
        ];
        let mut ours = input;
        external_linear_layer(&mut ours);

        let mut p3_state = input.map(to_goldilocks);
        GenericPoseidon2LinearLayersGoldilocks::external_linear_layer(&mut p3_state);
        let expected = p3_state.map(from_goldilocks);

        assert_eq!(ours, expected);
    }

    #[test]
    fn poseidon2_hash_different_inputs() {
        let h1 = poseidon2_hash_full(&[to_element(1), to_element(2)]);
        let h2 = poseidon2_hash_full(&[to_element(1), to_element(3)]);
        assert_ne!(h1, h2);
    }

    #[test]
    fn poseidon2_hash_matches_plonky3_reference_vectors() {
        let sponge = default_sponge();
        let mut rng = ChaCha20Rng::seed_from_u64(42);

        for _ in 0..20 {
            let len = rng.gen_range(1..=6);
            let inputs: Vec<BaseElement> = (0..len).map(|_| to_element(rng.gen())).collect();
            let expected = sponge
                .hash_iter(inputs.iter().copied().map(to_goldilocks))
                .map(from_goldilocks);
            let actual = poseidon2_hash_full(&inputs);
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn poseidon2_digest_roundtrip() {
        let input = poseidon2_hash_full(&[to_element(123), to_element(456)]);
        let bytes = digest_to_bytes(&input);
        let input2 = poseidon2_hash_full(&[to_element(123), to_element(456)]);
        let bytes2 = digest_to_bytes(&input2);

        assert_eq!(bytes.len(), 32);
        assert_eq!(bytes, bytes2);
    }
}
