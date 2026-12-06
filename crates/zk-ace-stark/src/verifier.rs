//! ZK-ACE STARK v2 Verifier (Rust native).

use crate::air::ZkAcePublicInputs;
use crate::prover::default_proof_options;
use winterfell::{verify, AcceptableOptions, Proof};

/// Verify a ZK-ACE STARK v2 proof natively.
pub fn verify_proof(proof: &Proof, public_inputs: &ZkAcePublicInputs) -> bool {
    use crate::keccak_hasher::KeccakHash;
    let acceptable = AcceptableOptions::OptionSet(vec![default_proof_options()]);
    verify::<
        crate::air::ZkAceAir,
        KeccakHash,
        winterfell::crypto::DefaultRandomCoin<KeccakHash>,
        winterfell::crypto::MerkleTree<KeccakHash>,
    >(proof.clone(), public_inputs.clone(), &acceptable)
    .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::air::MODE_USEROP;
    use crate::prover::{compute_public_inputs, default_proof_options, ZkAceProver, ZkAceWitness};
    use winterfell::math::{fields::f64::BaseElement, FieldElement};
    use winterfell::Prover;

    fn test_witness() -> (ZkAceWitness, [BaseElement; 4]) {
        let secret = [0x77u8; 32];
        let witness = ZkAceWitness::from_secret_bytes(&secret, 42161, 0, MODE_USEROP);
        let tx_hash = [
            BaseElement::new(0xAAAAu64),
            BaseElement::new(0xBBBBu64),
            BaseElement::new(0xCCCCu64),
            BaseElement::new(0xDDDDu64),
        ];
        (witness, tx_hash)
    }

    #[test]
    fn prove_verify_round_trip_and_context_binding() {
        let (witness, tx_hash) = test_witness();
        let public_inputs = compute_public_inputs(&witness, tx_hash);
        let prover = ZkAceProver::new(default_proof_options(), public_inputs.clone());
        let trace = prover.build_trace(&witness);
        let proof = prover.prove(trace).expect("Proof generation failed");

        assert!(verify_proof(&proof, &public_inputs), "Valid proof must verify");

        let mut bad_id = public_inputs.clone();
        bad_id.id_com[0] += BaseElement::ONE;
        assert!(!verify_proof(&proof, &bad_id), "Wrong id_com must fail");

        let mut bad_nonce = public_inputs.clone();
        bad_nonce.nonce += BaseElement::ONE;
        assert!(!verify_proof(&proof, &bad_nonce), "Wrong nonce must fail");

        let mut bad_domain = public_inputs.clone();
        bad_domain.domain += BaseElement::ONE;
        assert!(!verify_proof(&proof, &bad_domain), "Wrong domain must fail");

        let mut bad_hash = public_inputs.clone();
        bad_hash.user_op_hash[0] += BaseElement::ONE;
        assert!(!verify_proof(&proof, &bad_hash), "Wrong hash must fail");

        let mut bad_mode = public_inputs;
        bad_mode.mode = BaseElement::ONE;
        assert!(!verify_proof(&proof, &bad_mode), "Wrong mode must fail");
    }
}
