//! Generate deterministic STARK v2 fixtures for Foundry cross-verification.

use std::fs;
use std::path::Path;
use winterfell::math::fields::f64::BaseElement;
use winterfell::Prover;
use zk_ace_stark::air::{MODE_EIP1271, MODE_USEROP};
use zk_ace_stark::keccak_hasher::KeccakHash;
use zk_ace_stark::prover::{compute_public_inputs, default_proof_options, ZkAceProver, ZkAceWitness};
use zk_ace_stark::solidity_proof::encode_solidity_proof;
use zk_ace_stark::verifier::verify_proof;
use winterfell::crypto::{Digest, Hasher};

fn hash_bytes_to_limbs(bytes: &[u8; 32]) -> [BaseElement; 4] {
    [
        BaseElement::new(u64::from_be_bytes(bytes[0..8].try_into().unwrap())),
        BaseElement::new(u64::from_be_bytes(bytes[8..16].try_into().unwrap())),
        BaseElement::new(u64::from_be_bytes(bytes[16..24].try_into().unwrap())),
        BaseElement::new(u64::from_be_bytes(bytes[24..32].try_into().unwrap())),
    ]
}

fn pack_id_com(id_com: &[BaseElement; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&id_com[i].as_int().to_be_bytes());
    }
    out
}

fn main() {
    let out_dir = Path::new("contracts/test/fixtures/stark_v2");
    fs::create_dir_all(out_dir).expect("create fixture dir");

    let secret = [0x42u8; 32];

    // Fixture 0: chainId=42161, zkNonce=0, userOpHash=0xAAAA..AAAA
    let op_hash_0 = [0xAAu8; 32];
    let w0 = ZkAceWitness::from_secret_bytes(&secret, 42161, 0, MODE_USEROP);
    let pi0 = compute_public_inputs(&w0, hash_bytes_to_limbs(&op_hash_0));
    let prover0 = ZkAceProver::new(default_proof_options(), pi0.clone());
    let proof0 = prover0.prove(prover0.build_trace(&w0)).expect("prove 0");
    assert!(verify_proof(&proof0, &pi0));
    let enc0 = encode_solidity_proof(&proof0, &pi0).expect("encode 0");

    // Fixture 1: chainId=42161, zkNonce=1, userOpHash=0xBBBB..BBBB
    let op_hash_1 = [0xBBu8; 32];
    let w1 = ZkAceWitness::from_secret_bytes(&secret, 42161, 1, MODE_USEROP);
    let pi1 = compute_public_inputs(&w1, hash_bytes_to_limbs(&op_hash_1));
    let prover1 = ZkAceProver::new(default_proof_options(), pi1.clone());
    let proof1 = prover1.prove(prover1.build_trace(&w1)).expect("prove 1");
    assert!(verify_proof(&proof1, &pi1));
    let enc1 = encode_solidity_proof(&proof1, &pi1).expect("encode 1");

    // Fixture 2: EIP-1271 for account 0x1111..1111, chainId=42161, digest=0xCCCC..CCCC
    let account = [0x11u8; 20];
    let digest = [0xCCu8; 32];
    let mut eip_buf = Vec::new();
    eip_buf.extend_from_slice(b"ZK-ACE:EIP1271:STARK:v2");
    eip_buf.extend_from_slice(&account);
    eip_buf.extend_from_slice(&digest);
    let eip_hash = KeccakHash::hash(&eip_buf).as_bytes();
    let w2 = ZkAceWitness::from_secret_bytes(&secret, 42161, 0, MODE_EIP1271);
    let pi2 = compute_public_inputs(&w2, hash_bytes_to_limbs(&eip_hash));
    let prover2 = ZkAceProver::new(default_proof_options(), pi2.clone());
    let proof2 = prover2.prove(prover2.build_trace(&w2)).expect("prove 2");
    assert!(verify_proof(&proof2, &pi2));
    let enc2 = encode_solidity_proof(&proof2, &pi2).expect("encode 2");

    let commitment = pack_id_com(&pi0.id_com);
    fs::write(out_dir.join("commitment.hex"), format!("0x{}", hex::encode(commitment))).unwrap();
    fs::write(out_dir.join("proof_nonce0.hex"), format!("0x{}", hex::encode(&enc0))).unwrap();
    fs::write(out_dir.join("proof_nonce1.hex"), format!("0x{}", hex::encode(&enc1))).unwrap();
    fs::write(out_dir.join("proof_eip1271.hex"), format!("0x{}", hex::encode(&enc2))).unwrap();

    println!("Generated STARK v2 fixtures:");
    println!("  commitment: 0x{}", hex::encode(commitment));
    println!("  proof_nonce0: {} bytes", enc0.len());
    println!("  proof_nonce1: {} bytes", enc1.len());
    println!("  proof_eip1271: {} bytes", enc2.len());
}
