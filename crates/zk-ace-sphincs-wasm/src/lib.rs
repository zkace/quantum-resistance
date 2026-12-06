//! Browser WASM bindings for ZK-ACE v2 SPHINCS- C7.
//!
//! Keeps the SPHINCS- C7 keypair + cached top Merkle subtree inside WASM linear memory
//! as an opaque session handle, so:
//!   - Private key seed (`sk_seed`) never leaves WASM memory to JS strings
//!   - Top subtree (4,096 WOTS keys) is computed once at unlock (~0.3s) and cached
//!   - Signing a transaction takes only ~0.4-0.8s in a Web Worker
//!   - Calling `destroy()` / dropping the handle zeroizes `sk_seed` immediately

use wasm_bindgen::prelude::*;
use zeroize::Zeroize;
use zk_ace_sphincs::{verify_user_op, SphincsKeypair};

fn js_err(msg: &str) -> JsValue {
    #[cfg(target_arch = "wasm32")]
    {
        JsValue::from_str(msg)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = msg;
        JsValue::NULL
    }
}

fn parse_bytes32(hex_str: &str) -> Result<[u8; 32], JsValue> {
    let clean = hex_str.strip_prefix("0x").unwrap_or(hex_str);
    let bytes = hex::decode(clean).map_err(|e| js_err(&format!("Invalid hex: {e}")))?;
    if bytes.len() != 32 {
        return Err(js_err("Expected exactly 32 bytes"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn parse_bytes20(hex_str: &str) -> Result<[u8; 20], JsValue> {
    let clean = hex_str.strip_prefix("0x").unwrap_or(hex_str);
    let bytes = hex::decode(clean).map_err(|e| js_err(&format!("Invalid hex: {e}")))?;
    if bytes.len() != 20 {
        return Err(js_err("Expected exactly 20 bytes"));
    }
    let mut out = [0u8; 20];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Session-scoped SPHINCS- C7 signer with cached top Merkle subtree.
/// Secret seed is zeroized on drop / `destroy()`.
#[wasm_bindgen]
pub struct SphincsSession {
    keypair: Option<SphincsKeypair>,
}

#[wasm_bindgen]
impl SphincsSession {
    /// Construct a session from a 64-byte master seed (derived in JS via PBKDF2-SHA512).
    #[wasm_bindgen(constructor)]
    pub fn from_seed(master_seed: &[u8]) -> Result<SphincsSession, JsValue> {
        let mut seed_copy = master_seed.to_vec();
        let res = SphincsKeypair::from_master_seed(&seed_copy);
        seed_copy.zeroize();
        let keypair = res.map_err(|e| js_err(&e))?;
        Ok(Self {
            keypair: Some(keypair),
        })
    }

    /// Derive directly from a normalized BIP-39 mnemonic inside WASM.
    pub fn from_mnemonic(mnemonic: &str) -> Result<SphincsSession, JsValue> {
        let keypair = SphincsKeypair::from_mnemonic(mnemonic).map_err(|e| js_err(&e))?;
        Ok(Self {
            keypair: Some(keypair),
        })
    }

    /// Canonical 32-byte identity commitment (pkSeed16 || pkRoot16) as 0x-prefixed hex.
    pub fn commitment(&self) -> Result<String, JsValue> {
        let kp = self
            .keypair
            .as_ref()
            .ok_or_else(|| js_err("Session has been destroyed"))?;
        Ok(format!("0x{}", hex::encode(kp.commitment())))
    }

    /// Sign an ERC-4337 UserOperation hash bound to (chain_id, zk_nonce).
    /// Returns 0x-prefixed 3,704-byte SPHINCS- C7 signature hex.
    pub fn sign_user_op(
        &self,
        chain_id: u64,
        zk_nonce: u64,
        user_op_hash_hex: &str,
    ) -> Result<String, JsValue> {
        let kp = self
            .keypair
            .as_ref()
            .ok_or_else(|| js_err("Session has been destroyed"))?;
        let hash = parse_bytes32(user_op_hash_hex)?;
        let sig = kp
            .sign_user_op(chain_id, zk_nonce, &hash)
            .map_err(|e| js_err(&e))?;
        Ok(format!("0x{}", hex::encode(sig)))
    }

    /// Sign an EIP-1271 digest bound to (chain_id, account_address).
    pub fn sign_eip1271(
        &self,
        chain_id: u64,
        account_hex: &str,
        digest_hex: &str,
    ) -> Result<String, JsValue> {
        let kp = self
            .keypair
            .as_ref()
            .ok_or_else(|| js_err("Session has been destroyed"))?;
        let account = parse_bytes20(account_hex)?;
        let digest = parse_bytes32(digest_hex)?;
        let sig = kp
            .sign_eip1271(chain_id, &account, &digest)
            .map_err(|e| js_err(&e))?;
        Ok(format!("0x{}", hex::encode(sig)))
    }

    /// Immediately zeroize and release secret key material.
    pub fn destroy(&mut self) {
        self.keypair = None;
    }
}

/// Stateless helper: compute the 32-byte SPHINCS- C7 commitment from a 64-byte master seed.
#[wasm_bindgen]
pub fn compute_sphincs_commitment(master_seed: &[u8]) -> Result<String, JsValue> {
    let mut seed_copy = master_seed.to_vec();
    let res = SphincsKeypair::from_master_seed(&seed_copy);
    seed_copy.zeroize();
    let kp = res.map_err(|e| js_err(&e))?;
    Ok(format!("0x{}", hex::encode(kp.commitment())))
}

/// Stateless verifier helper (browser-side sanity check before submitting to bundler).
#[wasm_bindgen]
pub fn verify_sphincs_user_op(
    commitment_hex: &str,
    chain_id: u64,
    zk_nonce: u64,
    user_op_hash_hex: &str,
    sig_hex: &str,
) -> Result<bool, JsValue> {
    let commitment = parse_bytes32(commitment_hex)?;
    let user_op_hash = parse_bytes32(user_op_hash_hex)?;
    let sig_clean = sig_hex.strip_prefix("0x").unwrap_or(sig_hex);
    let sig = hex::decode(sig_clean).map_err(|e| js_err(&format!("Invalid sig hex: {e}")))?;
    Ok(verify_user_op(
        &commitment,
        chain_id,
        zk_nonce,
        &user_op_hash,
        &sig,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasm_session_roundtrip() {
        let seed = [0x33u8; 64];
        let mut sess = SphincsSession::from_seed(&seed).unwrap();
        let com = sess.commitment().unwrap();
        let op_hash = "0x1111111111111111111111111111111111111111111111111111111111111111";
        let sig = sess.sign_user_op(42161, 0, op_hash).unwrap();
        assert_eq!((sig.len() - 2) / 2, 3704);
        assert!(verify_sphincs_user_op(&com, 42161, 0, op_hash, &sig).unwrap());
        assert!(!verify_sphincs_user_op(&com, 42161, 1, op_hash, &sig).unwrap());
        sess.destroy();
        assert!(sess.commitment().is_err());
    }
}
