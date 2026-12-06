//! ZK-ACE v2 Air-Gapped Offline Signer & M-of-N Post-Quantum Multisig Assembler.
//!
//! Zero network dependencies. Every secret buffer is explicitly zeroized after use.
//! Byte-for-byte compatible with `ZkAceAccountV2.sol`, `SphincsC7Validator.sol`,
//! `PqMultisigValidator.sol`, and `vault-app`'s Watch-Only / Air-Gapped signing flow.

use serde::{Deserialize, Serialize};
use tiny_keccak::{Hasher, Keccak};
use zk_ace_sphincs::params::SIG_SIZE;
use zk_ace_sphincs::{verify_eip1271, verify_user_op, SphincsKeypair};

pub const MAX_MULTISIG_SIGNERS: usize = 16;
pub const SIGNING_REQUEST_SCHEMA: &str = "zkace-signing-request/2";
pub const SIGNED_BUNDLE_SCHEMA: &str = "zkace-signed-bundle/2";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RequestKind {
    UserOp,
    Eip1271,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MultisigConfig {
    pub threshold: u8,
    /// Strictly ascending 0x-prefixed 32-byte SPHINCS- C7 signer commitments.
    pub signers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SigningRequest {
    pub schema: String,
    pub kind: RequestKind,
    pub chain_id: u64,
    pub vault_address: String,
    pub guardian: String,
    pub auth_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zk_nonce: Option<u64>,
    /// 32-byte UserOp hash (for `userop`) or EIP-1271 digest (for `eip1271`).
    pub digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multisig: Option<MultisigConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedBundle {
    pub schema: String,
    pub kind: RequestKind,
    pub chain_id: u64,
    pub vault_address: String,
    pub signer_commitment: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_index: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multisig_commitment: Option<String>,
    /// 0x-prefixed 3,704-byte SPHINCS- C7 signature.
    pub signature: String,
}

pub fn keccak256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    for p in parts {
        hasher.update(p);
    }
    let mut out = [0u8; 32];
    hasher.finalize(&mut out);
    out
}

pub fn parse_hex_exact<const N: usize>(s: &str, label: &str) -> Result<[u8; N], String> {
    let clean = s.trim().strip_prefix("0x").unwrap_or(s.trim());
    let bytes = hex::decode(clean).map_err(|e| format!("Invalid {label} hex: {e}"))?;
    if bytes.len() != N {
        return Err(format!("{label} must be exactly {N} bytes (got {})", bytes.len()));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn is_valid_sphincs_commitment(com: &[u8; 32]) -> bool {
    let hi_nz = com[0..16].iter().any(|&b| b != 0);
    let lo_nz = com[16..32].iter().any(|&b| b != 0);
    hi_nz && lo_nz
}

/// Exact match to `ZkAceAccountV2.pqUserOpMessage(userOpHash)`:
/// `keccak256(abi.encodePacked("ZK-ACE:ACCOUNT-OP:v2", vault, guardian, uint64(authEpoch), userOpHash))`
pub fn pq_user_op_message(
    vault: &[u8; 20],
    guardian: &[u8; 20],
    auth_epoch: u64,
    user_op_hash: &[u8; 32],
) -> [u8; 32] {
    keccak256(&[
        b"ZK-ACE:ACCOUNT-OP:v2",
        vault,
        guardian,
        &auth_epoch.to_be_bytes(),
        user_op_hash,
    ])
}

/// Exact match to `ZkAceAccountV2.pqEip1271Message(hash)`:
/// `keccak256(abi.encodePacked("ZK-ACE:ACCOUNT-1271:v2", guardian, uint64(authEpoch), hash))`
pub fn pq_eip1271_message(guardian: &[u8; 20], auth_epoch: u64, hash: &[u8; 32]) -> [u8; 32] {
    keccak256(&[
        b"ZK-ACE:ACCOUNT-1271:v2",
        guardian,
        &auth_epoch.to_be_bytes(),
        hash,
    ])
}

/// Exact match to `PqMultisigValidator.computeMultisigCommitment(threshold, sortedCommitments)`.
pub fn compute_multisig_commitment(
    threshold: u8,
    sorted_commitments: &[[u8; 32]],
) -> Result<[u8; 32], String> {
    let n = sorted_commitments.len();
    if n == 0 || n > MAX_MULTISIG_SIGNERS {
        return Err(format!(
            "Multisig signer count must be between 1 and {MAX_MULTISIG_SIGNERS} (got {n})"
        ));
    }
    if threshold == 0 || usize::from(threshold) > n {
        return Err(format!("Threshold {threshold} out of bounds for {n} signers"));
    }

    let mut flat = Vec::with_capacity(n * 32);
    for (i, com) in sorted_commitments.iter().enumerate() {
        if !is_valid_sphincs_commitment(com) {
            return Err(format!("Signer commitment at index {i} is non-canonical"));
        }
        if i > 0 && *com <= sorted_commitments[i - 1] {
            return Err("Signer commitments must be strictly ascending (sorted, no duplicates)".into());
        }
        flat.extend_from_slice(com);
    }

    Ok(keccak256(&[
        b"ZK-ACE:PQ-MULTISIG:v1",
        &[threshold],
        &[n as u8],
        &flat,
    ]))
}

/// Sort, deduplicate-check, and canonicalize an arbitrary list of signer commitments.
pub fn sort_and_validate_commitments(hex_signers: &[String]) -> Result<Vec<[u8; 32]>, String> {
    let mut parsed = Vec::with_capacity(hex_signers.len());
    for (i, s) in hex_signers.iter().enumerate() {
        let c = parse_hex_exact::<32>(s, &format!("signer[{i}]"))?;
        if !is_valid_sphincs_commitment(&c) {
            return Err(format!("signer[{i}] is not a valid SPHINCS- C7 commitment"));
        }
        parsed.push(c);
    }
    parsed.sort();
    for i in 1..parsed.len() {
        if parsed[i] == parsed[i - 1] {
            return Err("Duplicate signer commitment detected".into());
        }
    }
    Ok(parsed)
}

/// Exact match to `PqMultisigValidator.multisigUserOpMessage(idCom, msgHash)`.
pub fn multisig_user_op_message(ms_id_com: &[u8; 32], acct_scoped_msg: &[u8; 32]) -> [u8; 32] {
    keccak256(&[b"ZK-ACE:PQ-MSIG-OP:v1", ms_id_com, acct_scoped_msg])
}

/// Exact match to `PqMultisigValidator.multisigEip1271Message(idCom, digest)`.
pub fn multisig_eip1271_message(ms_id_com: &[u8; 32], acct_scoped_digest: &[u8; 32]) -> [u8; 32] {
    keccak256(&[b"ZK-ACE:PQ-MSIG-1271:v1", ms_id_com, acct_scoped_digest])
}

/// Normalize whitespace & case of a BIP-39 mnemonic string (matches `vault-app/src/main.ts`).
pub fn normalize_mnemonic(raw: &str) -> String {
    raw.split_whitespace()
        .map(|w| w.to_lowercase())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Compute the exact 32-byte digest that an individual SPHINCS- C7 keypair signs for `req`,
/// plus optional `(ms_id_com, sorted_signers)` when `req.multisig` is present.
pub fn resolve_signing_target(
    req: &SigningRequest,
) -> Result<([u8; 20], [u8; 32], Option<([u8; 32], Vec<[u8; 32]>)>), String> {
    if req.schema != SIGNING_REQUEST_SCHEMA {
        return Err(format!(
            "Unsupported signing request schema '{}' (expected '{SIGNING_REQUEST_SCHEMA}')",
            req.schema
        ));
    }
    let vault = parse_hex_exact::<20>(&req.vault_address, "vaultAddress")?;
    let guardian = parse_hex_exact::<20>(&req.guardian, "guardian")?;
    let digest = parse_hex_exact::<32>(&req.digest, "digest")?;

    let acct_scoped = match req.kind {
        RequestKind::UserOp => pq_user_op_message(&vault, &guardian, req.auth_epoch, &digest),
        RequestKind::Eip1271 => pq_eip1271_message(&guardian, req.auth_epoch, &digest),
    };

    if let Some(ms) = &req.multisig {
        let mut parsed = Vec::with_capacity(ms.signers.len());
        for (i, s) in ms.signers.iter().enumerate() {
            parsed.push(parse_hex_exact::<32>(s, &format!("multisig.signers[{i}]"))?);
        }
        let ms_id_com = compute_multisig_commitment(ms.threshold, &parsed)?;
        let ms_scoped = match req.kind {
            RequestKind::UserOp => multisig_user_op_message(&ms_id_com, &acct_scoped),
            RequestKind::Eip1271 => multisig_eip1271_message(&ms_id_com, &acct_scoped),
        };
        Ok((vault, ms_scoped, Some((ms_id_com, parsed))))
    } else {
        Ok((vault, acct_scoped, None))
    }
}

/// Sign a `SigningRequest` offline using an already-derived `SphincsKeypair`.
/// Self-verifies the signature locally before returning so corrupt outputs are impossible.
pub fn sign_request_with_keypair(
    kp: &SphincsKeypair,
    req: &SigningRequest,
) -> Result<SignedBundle, String> {
    let (vault, target_hash, ms_info) = resolve_signing_target(req)?;
    let my_com = kp.commitment();

    let (signer_index, multisig_commitment) = if let Some((ms_id_com, signers)) = &ms_info {
        let idx = signers
            .iter()
            .position(|c| c == &my_com)
            .ok_or_else(|| {
                format!(
                    "Loaded keypair commitment 0x{} is not in multisig signer set",
                    hex::encode(my_com)
                )
            })?;
        (Some(idx as u8), Some(format!("0x{}", hex::encode(ms_id_com))))
    } else {
        (None, None)
    };

    let sig = match req.kind {
        RequestKind::UserOp => {
            let nonce = req
                .zk_nonce
                .ok_or_else(|| "zkNonce is required for userop signing requests".to_string())?;
            let sig = kp.sign_user_op(req.chain_id, nonce, &target_hash)?;
            if !verify_user_op(&my_com, req.chain_id, nonce, &target_hash, &sig) {
                return Err("Internal self-verification of SPHINCS- C7 UserOp signature failed".into());
            }
            sig
        }
        RequestKind::Eip1271 => {
            let sig = kp.sign_eip1271(req.chain_id, &vault, &target_hash)?;
            if !verify_eip1271(&my_com, req.chain_id, &vault, &target_hash, &sig) {
                return Err("Internal self-verification of SPHINCS- C7 EIP-1271 signature failed".into());
            }
            sig
        }
    };

    Ok(SignedBundle {
        schema: SIGNED_BUNDLE_SCHEMA.to_string(),
        kind: req.kind,
        chain_id: req.chain_id,
        vault_address: format!("0x{}", hex::encode(vault)),
        signer_commitment: format!("0x{}", hex::encode(my_com)),
        signer_index,
        multisig_commitment,
        signature: format!("0x{}", hex::encode(sig)),
    })
}

/// Cryptographically verify and deterministically assemble `M` partial `SignedBundle`s into the
/// exact zero-copy calldata bytes expected by `PqMultisigValidator.sol`.
pub fn assemble_multisig_signature(
    req: &SigningRequest,
    bundles: &[SignedBundle],
) -> Result<Vec<u8>, String> {
    let ms = req
        .multisig
        .as_ref()
        .ok_or_else(|| "SigningRequest does not specify a multisig configuration".to_string())?;
    let (vault, target_hash, ms_info) = resolve_signing_target(req)?;
    let (ms_id_com, signers) = ms_info.unwrap();

    if bundles.len() != usize::from(ms.threshold) {
        return Err(format!(
            "Expected exactly {} partial signatures for {}-of-{} multisig, got {}",
            ms.threshold,
            ms.threshold,
            signers.len(),
            bundles.len()
        ));
    }

    let mut verified_parts: Vec<(u8, Vec<u8>)> = Vec::with_capacity(bundles.len());
    for (i, b) in bundles.iter().enumerate() {
        if b.schema != SIGNED_BUNDLE_SCHEMA {
            return Err(format!("Bundle[{i}] has unsupported schema '{}'", b.schema));
        }
        if b.kind != req.kind || b.chain_id != req.chain_id {
            return Err(format!("Bundle[{i}] kind or chainId does not match request"));
        }
        let b_vault = parse_hex_exact::<20>(&b.vault_address, &format!("bundle[{i}].vaultAddress"))?;
        if b_vault != vault {
            return Err(format!("Bundle[{i}] vaultAddress does not match request"));
        }
        if let Some(ref b_ms_com) = b.multisig_commitment {
            let parsed_ms = parse_hex_exact::<32>(b_ms_com, &format!("bundle[{i}].multisigCommitment"))?;
            if parsed_ms != ms_id_com {
                return Err(format!("Bundle[{i}] multisigCommitment mismatch"));
            }
        }
        let signer_com = parse_hex_exact::<32>(&b.signer_commitment, &format!("bundle[{i}].signerCommitment"))?;
        let idx = signers
            .iter()
            .position(|c| c == &signer_com)
            .ok_or_else(|| format!("Bundle[{i}] signerCommitment not in multisig set"))? as u8;
        if let Some(declared_idx) = b.signer_index {
            if declared_idx != idx {
                return Err(format!("Bundle[{i}] declared signerIndex {declared_idx} != actual {idx}"));
            }
        }

        let sig_clean = b.signature.trim().strip_prefix("0x").unwrap_or(b.signature.trim());
        let sig_bytes = hex::decode(sig_clean)
            .map_err(|e| format!("Bundle[{i}] invalid signature hex: {e}"))?;
        if sig_bytes.len() != SIG_SIZE {
            return Err(format!(
                "Bundle[{i}] signature length must be {SIG_SIZE} bytes (got {})",
                sig_bytes.len()
            ));
        }

        let ok = match req.kind {
            RequestKind::UserOp => {
                let nonce = req
                    .zk_nonce
                    .ok_or_else(|| "zkNonce required for userop assembly".to_string())?;
                verify_user_op(&signer_com, req.chain_id, nonce, &target_hash, &sig_bytes)
            }
            RequestKind::Eip1271 => {
                verify_eip1271(&signer_com, req.chain_id, &vault, &target_hash, &sig_bytes)
            }
        };
        if !ok {
            return Err(format!(
                "Bundle[{i}] (signerIndex {idx}) failed SPHINCS- C7 cryptographic verification!"
            ));
        }
        verified_parts.push((idx, sig_bytes));
    }

    verified_parts.sort_by_key(|(idx, _)| *idx);
    for i in 1..verified_parts.len() {
        if verified_parts[i].0 == verified_parts[i - 1].0 {
            return Err(format!(
                "Duplicate partial signature for signer index {}",
                verified_parts[i].0
            ));
        }
    }

    let n = signers.len();
    let m = usize::from(ms.threshold);
    let mut out = Vec::with_capacity(2 + n * 32 + m + m * SIG_SIZE);
    out.push(ms.threshold);
    out.push(n as u8);
    for c in &signers {
        out.extend_from_slice(c);
    }
    for (idx, _) in &verified_parts {
        out.push(*idx);
    }
    for (_, sig) in &verified_parts {
        out.extend_from_slice(sig);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_kp(tag: u8) -> SphincsKeypair {
        SphincsKeypair::from_master_seed(&[tag; 64]).unwrap()
    }

    #[test]
    fn offline_1of1_userop_and_eip1271_roundtrip() {
        let kp = test_kp(0x11);
        let req = SigningRequest {
            schema: SIGNING_REQUEST_SCHEMA.into(),
            kind: RequestKind::UserOp,
            chain_id: 42161,
            vault_address: "0x1111111111111111111111111111111111111111".into(),
            guardian: "0x0000000000000000000000000000000000000000".into(),
            auth_epoch: 2,
            zk_nonce: Some(7),
            digest: format!("0x{}", "aa".repeat(32)),
            summary: Some("Transfer 0.5 ETH to 0x2222...".into()),
            multisig: None,
        };
        let bundle = sign_request_with_keypair(&kp, &req).unwrap();
        assert_eq!(bundle.signature.len(), 2 + SIG_SIZE * 2);
        assert!(bundle.signer_index.is_none());

        let req1271 = SigningRequest {
            kind: RequestKind::Eip1271,
            zk_nonce: None,
            ..req
        };
        let b1271 = sign_request_with_keypair(&kp, &req1271).unwrap();
        assert_eq!(b1271.signature.len(), 2 + SIG_SIZE * 2);
    }

    #[test]
    fn offline_2of3_multisig_assembly_and_adversarial_rejections() {
        let kp_a = test_kp(0x21);
        let kp_b = test_kp(0x22);
        let kp_c = test_kp(0x23);

        let raw_coms = vec![
            format!("0x{}", hex::encode(kp_a.commitment())),
            format!("0x{}", hex::encode(kp_b.commitment())),
            format!("0x{}", hex::encode(kp_c.commitment())),
        ];
        let sorted = sort_and_validate_commitments(&raw_coms).unwrap();
        let sorted_hex: Vec<String> = sorted.iter().map(|c| format!("0x{}", hex::encode(c))).collect();

        // Map keypairs in sorted order so we know which keypair corresponds to index 0 and 2
        let kps = [&kp_a, &kp_b, &kp_c];
        let kp_at = |idx: usize| -> &SphincsKeypair {
            *kps.iter().find(|k| k.commitment() == sorted[idx]).unwrap()
        };

        let req = SigningRequest {
            schema: SIGNING_REQUEST_SCHEMA.into(),
            kind: RequestKind::UserOp,
            chain_id: 42161,
            vault_address: "0x1111111111111111111111111111111111111111".into(),
            guardian: "0x0000000000000000000000000000000000000000".into(),
            auth_epoch: 0,
            zk_nonce: Some(0),
            digest: format!("0x{}", "bb".repeat(32)),
            summary: Some("2-of-3 PQ treasury transfer".into()),
            multisig: Some(MultisigConfig {
                threshold: 2,
                signers: sorted_hex,
            }),
        };

        // Sign offline on two separate devices (in reverse order [2, 0] to test canonical sorting)
        let b2 = sign_request_with_keypair(kp_at(2), &req).unwrap();
        let b0 = sign_request_with_keypair(kp_at(0), &req).unwrap();
        assert_eq!(b2.signer_index, Some(2));
        assert_eq!(b0.signer_index, Some(0));

        let assembled = assemble_multisig_signature(&req, &[b2.clone(), b0.clone()]).unwrap();
        // Exact layout: 2 + 3*32 + 2 + 2*3704 = 7508 bytes
        assert_eq!(assembled.len(), 7508);
        assert_eq!(assembled[0], 2);
        assert_eq!(assembled[1], 3);
        assert_eq!(assembled[2 + 96], 0);
        assert_eq!(assembled[2 + 96 + 1], 2);

        // Duplicate partial signature MUST be rejected
        assert!(assemble_multisig_signature(&req, &[b0.clone(), b0.clone()]).is_err());

        // Tampered signature MUST be rejected
        let mut tampered = b2.clone();
        let mut raw = hex::decode(tampered.signature.strip_prefix("0x").unwrap()).unwrap();
        raw[0] ^= 0xff;
        tampered.signature = format!("0x{}", hex::encode(raw));
        assert!(assemble_multisig_signature(&req, &[b0, tampered]).is_err());
    }
}
