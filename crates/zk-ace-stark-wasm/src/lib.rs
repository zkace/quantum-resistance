//! WASM wrapper for the ZK-ACE STARK v2 True-ZK Prover (optional research module).
//!
//! Fixes all v1 WASM flaws:
//! - Preserves full 256-bit secret entropy (4 Goldilocks elements, not truncated to 64 bits).
//! - Generates True-ZK proofs (128-row trace with 96 CSPRNG blinding rows per column).
//! - Returns compact canonical Solidity calldata (~27 KB vs 85 KB in v1).
//! - Zeroizes all secret buffers immediately.
//! - Removes legacy Rescue-Prime dead paths.

use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;
use winterfell::crypto::{Digest, Hasher};
use winterfell::math::fields::f64::BaseElement;
use winterfell::Prover;
use zeroize::Zeroize;

use zk_ace_stark::air::{MODE_EIP1271, MODE_USEROP};
use zk_ace_stark::keccak_hasher::KeccakHash;
use zk_ace_stark::prover::{
    compute_public_inputs, default_proof_options, derive_id_commitment, secret_bytes_to_elements,
    ZkAceProver, ZkAceWitness,
};
use zk_ace_stark::solidity_proof::encode_solidity_proof;

fn js_error(message: &str) -> JsValue {
    #[cfg(target_arch = "wasm32")]
    {
        JsValue::from_str(message)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = message;
        JsValue::NULL
    }
}

fn deserialize_u64_flexible<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum NumOrStr {
        Num(u64),
        Str(String),
    }
    match NumOrStr::deserialize(deserializer)? {
        NumOrStr::Num(v) => Ok(v),
        NumOrStr::Str(s) => s.parse::<u64>().map_err(serde::de::Error::custom),
    }
}

#[derive(Deserialize)]
struct WitnessInputV2 {
    /// 32-byte secret key material (0x-prefixed hex, full 256-bit entropy).
    secret: String,
    /// Chain ID (block.chainid) — accepts u64 number or exact decimal string.
    #[serde(deserialize_with = "deserialize_u64_flexible")]
    chain_id: u64,
    /// Account-local monotonic zkNonce — accepts u64 number or exact decimal string.
    #[serde(deserialize_with = "deserialize_u64_flexible")]
    nonce: u64,
    /// 32-byte ERC-4337 userOpHash (0x-prefixed hex).
    user_op_hash: String,
}

#[derive(Serialize)]
struct ProofOutputV2 {
    proof: String,
    id_com: String,
    proof_bytes: usize,
}

fn decode_exact<const N: usize>(hex_str: &str, label: &str) -> Result<[u8; N], JsValue> {
    let clean = hex_str.strip_prefix("0x").unwrap_or(hex_str);
    let mut bytes = hex::decode(clean).map_err(|e| js_error(&format!("Invalid {label} hex: {e}")))?;
    if bytes.len() != N {
        bytes.zeroize();
        return Err(js_error(&format!("{label} must be exactly {N} bytes")));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    bytes.zeroize();
    Ok(out)
}

fn hash_bytes_to_limbs(bytes: &[u8; 32]) -> [BaseElement; 4] {
    [
        BaseElement::new(u64::from_be_bytes(bytes[0..8].try_into().unwrap())),
        BaseElement::new(u64::from_be_bytes(bytes[8..16].try_into().unwrap())),
        BaseElement::new(u64::from_be_bytes(bytes[16..24].try_into().unwrap())),
        BaseElement::new(u64::from_be_bytes(bytes[24..32].try_into().unwrap())),
    ]
}

fn pack_elements_hex(elems: &[BaseElement; 4]) -> String {
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&elems[i].as_int().to_be_bytes());
    }
    format!("0x{}", hex::encode(out))
}

/// Compute the chain-agnostic STARK v2 Poseidon2 identity commitment from a 32-byte secret.
#[wasm_bindgen]
pub fn compute_stark_v2_commitment(secret_hex: &str) -> Result<String, JsValue> {
    let mut secret = decode_exact::<32>(secret_hex, "secret")?;
    let rev = secret_bytes_to_elements(&secret);
    secret.zeroize();
    let id_com = derive_id_commitment(&rev);
    Ok(pack_elements_hex(&id_com))
}

/// Generate a compact True-ZK STARK v2 proof for an ERC-4337 UserOperation.
#[wasm_bindgen]
pub fn generate_stark_v2_proof(witness_json: &str) -> Result<String, JsValue> {
    let input: WitnessInputV2 = serde_json::from_str(witness_json)
        .map_err(|e| js_error(&format!("Invalid witness JSON: {e}")))?;

    let mut secret = decode_exact::<32>(&input.secret, "secret")?;
    let user_op_hash = decode_exact::<32>(&input.user_op_hash, "user_op_hash")?;

    let witness = ZkAceWitness::from_secret_bytes(&secret, input.chain_id, input.nonce, MODE_USEROP);
    secret.zeroize();

    let pi = compute_public_inputs(&witness, hash_bytes_to_limbs(&user_op_hash));
    let prover = ZkAceProver::new(default_proof_options(), pi.clone());
    let trace = prover.build_trace(&witness);
    drop(witness);

    let proof = prover
        .prove(trace)
        .map_err(|e| js_error(&format!("STARK v2 prove failed: {e}")))?;
    let encoded = encode_solidity_proof(&proof, &pi)
        .map_err(|e| js_error(&format!("STARK v2 encode failed: {e}")))?;

    let out = ProofOutputV2 {
        proof_bytes: encoded.len(),
        proof: format!("0x{}", hex::encode(&encoded)),
        id_com: pack_elements_hex(&pi.id_com),
    };
    serde_json::to_string(&out).map_err(|e| js_error(&format!("JSON serialize failed: {e}")))
}

/// Generate a True-ZK STARK v2 proof for an EIP-1271 off-chain signature.
#[wasm_bindgen]
pub fn generate_stark_v2_eip1271_proof(
    secret_hex: &str,
    chain_id: u64,
    account_hex: &str,
    digest_hex: &str,
) -> Result<String, JsValue> {
    let mut secret = decode_exact::<32>(secret_hex, "secret")?;
    let account = decode_exact::<20>(account_hex, "account")?;
    let digest = decode_exact::<32>(digest_hex, "digest")?;

    let mut domain_buf = [0u8; 23 + 20 + 32];
    domain_buf[0..23].copy_from_slice(b"ZK-ACE:EIP1271:STARK:v2");
    domain_buf[23..43].copy_from_slice(&account);
    domain_buf[43..75].copy_from_slice(&digest);
    let eip_hash = KeccakHash::hash(&domain_buf).as_bytes();

    let witness = ZkAceWitness::from_secret_bytes(&secret, chain_id, 0, MODE_EIP1271);
    secret.zeroize();

    let pi = compute_public_inputs(&witness, hash_bytes_to_limbs(&eip_hash));
    let prover = ZkAceProver::new(default_proof_options(), pi.clone());
    let trace = prover.build_trace(&witness);
    drop(witness);

    let proof = prover
        .prove(trace)
        .map_err(|e| js_error(&format!("STARK v2 EIP-1271 prove failed: {e}")))?;
    let encoded = encode_solidity_proof(&proof, &pi)
        .map_err(|e| js_error(&format!("STARK v2 encode failed: {e}")))?;

    Ok(format!("0x{}", hex::encode(&encoded)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasm_v2_commitment_and_proof_roundtrip() {
        let secret = "0x4242424242424242424242424242424242424242424242424242424242424242";
        let com = compute_stark_v2_commitment(secret).unwrap();
        assert_eq!(com.len(), 66);

        let witness_json = format!(
            r#"{{"secret":"{secret}","chain_id":42161,"nonce":0,"user_op_hash":"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}"#
        );
        let res = generate_stark_v2_proof(&witness_json).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&res).unwrap();
        assert_eq!(parsed["id_com"].as_str().unwrap(), com);
        assert!(parsed["proof_bytes"].as_u64().unwrap() < 32_000);
    }
}
