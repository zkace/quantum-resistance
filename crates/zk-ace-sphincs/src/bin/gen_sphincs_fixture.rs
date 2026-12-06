//! Generate deterministic SPHINCS- C7 test fixtures for Foundry cross-verification.

use std::fs;
use std::path::Path;
use zk_ace_sphincs::{hash, verify_raw, verify_user_op, SphincsKeypair};

fn main() {
    let out_dir = Path::new("contracts/test/fixtures/sphincs");
    fs::create_dir_all(out_dir).expect("create fixture dir");

    let seed = [0x42u8; 64];
    let kp = SphincsKeypair::from_master_seed(&seed).expect("keygen");
    let commitment = kp.commitment();

    // Fixture 0: chainId=42161, zkNonce=0, userOpHash=0xAAAA...AAAA
    let op_hash_0 = [0xAAu8; 32];
    let sig_0 = kp.sign_user_op(42161, 0, &op_hash_0).expect("sign 0");
    assert!(verify_user_op(&commitment, 42161, 0, &op_hash_0, &sig_0));

    // Fixture 1: chainId=42161, zkNonce=1, userOpHash=0xBBBB...BBBB
    let op_hash_1 = [0xBBu8; 32];
    let sig_1 = kp.sign_user_op(42161, 1, &op_hash_1).expect("sign 1");
    assert!(verify_user_op(&commitment, 42161, 1, &op_hash_1, &sig_1));

    // Fixture 2: EIP-1271 for account 0x1111...1111, chainId=42161, digest=0xCCCC...CCCC
    let account = [0x11u8; 20];
    let digest = [0xCCu8; 32];
    let sig_1271 = kp
        .sign_eip1271(42161, &account, &digest)
        .expect("sign eip1271");

    // Fixture 3: Base chainId=8453, zkNonce=0, userOpHash=0xDDDD...DDDD
    let op_hash_base = [0xDDu8; 32];
    let sig_base = kp
        .sign_user_op(8453, 0, &op_hash_base)
        .expect("sign base");
    assert!(verify_user_op(&commitment, 8453, 0, &op_hash_base, &sig_base));

    // Fixture 4: Raw/ERC-7913 signature over exact UserOp domain_message_hash (oracle attack test!)
    let domain_msg_0 = hash::u256_to_be(hash::domain_message_hash(42161, 0, &op_hash_0));
    let sig_raw_oracle = kp.sign_raw(&domain_msg_0).expect("sign raw oracle");
    assert!(verify_raw(&commitment, &domain_msg_0, &sig_raw_oracle));
    assert!(!verify_user_op(&commitment, 42161, 0, &op_hash_0, &sig_raw_oracle));

    fs::write(
        out_dir.join("commitment.hex"),
        format!("0x{}", hex::encode(commitment)),
    )
    .unwrap();
    fs::write(out_dir.join("sig_nonce0.hex"), format!("0x{}", hex::encode(&sig_0))).unwrap();
    fs::write(out_dir.join("sig_nonce1.hex"), format!("0x{}", hex::encode(&sig_1))).unwrap();
    fs::write(
        out_dir.join("sig_eip1271.hex"),
        format!("0x{}", hex::encode(&sig_1271)),
    )
    .unwrap();
    fs::write(
        out_dir.join("sig_base_nonce0.hex"),
        format!("0x{}", hex::encode(&sig_base)),
    )
    .unwrap();
    fs::write(
        out_dir.join("sig_raw_oracle.hex"),
        format!("0x{}", hex::encode(&sig_raw_oracle)),
    )
    .unwrap();

    println!("Generated SPHINCS- C7 fixtures:");
    println!("  commitment: 0x{}", hex::encode(commitment));
    println!("  sig_nonce0: {} bytes", sig_0.len());
    println!("  sig_nonce1: {} bytes", sig_1.len());
    println!("  sig_eip1271: {} bytes", sig_1271.len());
    println!("  sig_base_nonce0: {} bytes", sig_base.len());
}
