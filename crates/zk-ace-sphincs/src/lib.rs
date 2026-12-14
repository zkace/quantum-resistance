//! Pure Post-Quantum SPHINCS- C7 Keypair, Signing, and Verification.
//!
//! Zero elliptic curves. Zero trusted setup. Stored signing keys use ZeroizeOnDrop.
//! Supports `#![no_std]` with `--no-default-features` via `SphincsCompactSigner` for
//! constrained Secure Elements (e.g., Ledger ST33 / `ledger-device-rust-sdk`).

#![cfg_attr(not(feature = "std"), no_std)]

pub mod fors;
pub mod hash;
pub mod merkle;
pub mod params;
pub mod wots;

use hash::U256;
use hmac::{Hmac, Mac};
use params::*;
use pbkdf2::pbkdf2_hmac;
use sha2::Sha512;
use zeroize::{Zeroize, ZeroizeOnDrop};

type HmacSha512 = Hmac<Sha512>;

fn derive_seed_keys(master_seed: &[u8]) -> Result<(U256, U256, U256), &'static str> {
    if master_seed.len() < 32 {
        return Err("master seed must be at least 32 bytes");
    }

    let mut mac =
        HmacSha512::new_from_slice(KDF_SALT_V2).map_err(|_| "HMAC-SHA512 init failed")?;
    mac.update(master_seed);
    let mut derived = mac.finalize().into_bytes();

    // Separate 256-bit preimages for pk_seed (public, 128-bit) and sk_seed (secret, 256-bit)
    let mut pk_buf = [0u8; 7 + 32];
    pk_buf[0..7].copy_from_slice(b"pk_seed");
    pk_buf[7..39].copy_from_slice(&derived[0..32]);
    let pk_seed = hash::mask_n(hash::keccak256(&pk_buf));

    let mut sk_buf = [0u8; 7 + 32];
    sk_buf[0..7].copy_from_slice(b"sk_seed");
    sk_buf[7..39].copy_from_slice(&derived[32..64]);
    let sk_seed = hash::keccak256(&sk_buf);

    // FIPS 205 key isolation: dedicated sk_prf for randomizer R grinding, separate from sk_seed
    let mut prf_buf = [0u8; 6 + 32];
    prf_buf[0..6].copy_from_slice(b"sk_prf");
    prf_buf[6..38].copy_from_slice(&derived[32..64]);
    let sk_prf = hash::keccak256(&prf_buf);

    derived.zeroize();
    pk_buf.zeroize();
    sk_buf.zeroize();
    prf_buf.zeroize();

    Ok((pk_seed, sk_seed, sk_prf))
}

/// Zero-heap, `#![no_std]`-compatible SPHINCS- C7 signer tailored for hardware Secure Elements
/// (such as Ledger ST33 / `ledger-device-rust-sdk`).
///
/// Streams tree traversal without a cached top subtree. The traversal arrays
/// alone do not measure peak stack use. Callers must also provide a full
/// signature buffer. Device RAM, timing and firmware integration are untested.
#[derive(ZeroizeOnDrop)]
pub struct SphincsCompactSigner {
    #[zeroize(skip)]
    pk_seed: U256,
    sk_seed: U256,
    sk_prf: U256,
    #[zeroize(skip)]
    pk_root: U256,
}

impl SphincsCompactSigner {
    /// Derive from a >= 32-byte master seed using zero heap allocations.
    pub fn from_master_seed(master_seed: &[u8]) -> Result<Self, &'static str> {
        let (pk_seed, sk_seed, sk_prf) = derive_seed_keys(master_seed)?;
        let (_, pk_root) = merkle::stream_subtree_auth(pk_seed, sk_seed, 1, 0, 0);
        if pk_seed == hash::ZERO || pk_root == hash::ZERO {
            return Err("Degenerate SPHINCS- C7 keypair (zero pk_seed or pk_root)");
        }
        Ok(Self {
            pk_seed,
            sk_seed,
            sk_prf,
            pk_root,
        })
    }

    /// Derive from a normalized mnemonic via PBKDF2-HMAC-SHA512 (600,000 iters) with zero heap allocs.
    pub fn from_mnemonic(mnemonic: &str) -> Result<Self, &'static str> {
        let mut derived = [0u8; 64];
        pbkdf2_hmac::<Sha512>(mnemonic.as_bytes(), KDF_SALT_V2, KDF_ITERATIONS, &mut derived);
        let res = Self::from_master_seed(&derived);
        derived.zeroize();
        res
    }

    pub fn commitment(&self) -> [u8; 32] {
        hash::pack_commitment(self.pk_seed, self.pk_root)
    }

    pub fn pk_seed(&self) -> U256 {
        self.pk_seed
    }

    pub fn pk_root(&self) -> U256 {
        self.pk_root
    }

    /// Sign into a caller-supplied 3,704-byte buffer with zero heap allocations.
    pub fn sign_with_domain_into(
        &self,
        message: &[u8; 32],
        hmsg_domain: &[u8; 32],
        out: &mut [u8; SIG_SIZE],
    ) -> Result<(), &'static str> {
        let msg = hash::u256_from_be(message);
        let (r, digest) =
            fors::grind_r_with_domain(self.pk_seed, self.sk_prf, self.pk_root, msg, hmsg_domain)?;
        let ht_idx = (hash::u256_shr(&digest, K * A) & ((1u64 << H) - 1)) as usize;
        let (fors_secrets, fors_auth_paths, fors_pk) =
            fors::sign_fors(self.pk_seed, self.sk_seed, digest)?;

        #[inline(always)]
        fn push_n(dst: &mut [u8; SIG_SIZE], cursor: &mut usize, v: U256) {
            dst[*cursor..*cursor + N].copy_from_slice(&hash::u256_to_be(v)[..N]);
            *cursor += N;
        }
        #[inline(always)]
        fn push_u32(dst: &mut [u8; SIG_SIZE], cursor: &mut usize, v: u32) {
            dst[*cursor..*cursor + 4].copy_from_slice(&v.to_be_bytes());
            *cursor += 4;
        }

        let mut cursor = 0usize;
        push_n(out, &mut cursor, r);
        for &s in &fors_secrets {
            push_n(out, &mut cursor, s);
        }
        for path in &fors_auth_paths {
            for &node in path {
                push_n(out, &mut cursor, node);
            }
        }

        // Layer 0 (bottom subtree)
        let idx_leaf0 = ht_idx & ((1 << SUBTREE_H) - 1);
        let idx_tree0 = (ht_idx >> SUBTREE_H) as u64;
        let (sigma0, count0) =
            wots::sign(self.pk_seed, self.sk_seed, 0, idx_tree0, idx_leaf0 as u32, fors_pk)?;
        let (auth0, root0) =
            merkle::stream_subtree_auth(self.pk_seed, self.sk_seed, 0, idx_tree0, idx_leaf0);
        for &s in &sigma0 {
            push_n(out, &mut cursor, s);
        }
        push_u32(out, &mut cursor, count0);
        for &node in &auth0 {
            push_n(out, &mut cursor, node);
        }

        // Layer 1 (top subtree — streamed traversal)
        let idx_leaf1 = (idx_tree0 as usize) & ((1 << SUBTREE_H) - 1);
        let (sigma1, count1) =
            wots::sign(self.pk_seed, self.sk_seed, 1, 0, idx_leaf1 as u32, root0)?;
        let (auth1, _root1) = merkle::stream_subtree_auth(self.pk_seed, self.sk_seed, 1, 0, idx_leaf1);
        for &s in &sigma1 {
            push_n(out, &mut cursor, s);
        }
        push_u32(out, &mut cursor, count1);
        for &node in &auth1 {
            push_n(out, &mut cursor, node);
        }

        debug_assert_eq!(cursor, SIG_SIZE);

        if !verify_with_domain(&self.commitment(), message, out, hmsg_domain) {
            return Err("SPHINCS- C7 self-verification failed");
        }
        Ok(())
    }

    pub fn sign_user_op_into(
        &self,
        chain_id: u64,
        zk_nonce: u64,
        user_op_hash: &[u8; 32],
        out: &mut [u8; SIG_SIZE],
    ) -> Result<(), &'static str> {
        let msg = hash::u256_to_be(hash::domain_message_hash(chain_id, zk_nonce, user_op_hash));
        self.sign_with_domain_into(&msg, &HMSG_DOMAIN_USEROP, out)
    }

    pub fn sign_eip1271_into(
        &self,
        chain_id: u64,
        account: &[u8; 20],
        digest: &[u8; 32],
        out: &mut [u8; SIG_SIZE],
    ) -> Result<(), &'static str> {
        let msg = hash::u256_to_be(hash::eip1271_message_hash(chain_id, account, digest));
        self.sign_with_domain_into(&msg, &HMSG_DOMAIN_EIP1271, out)
    }
}

/// Secret keypair with cached top subtree for sub-second signing.
/// Secret seed is automatically zeroized when dropped.
#[cfg(feature = "std")]
#[derive(ZeroizeOnDrop)]
pub struct SphincsKeypair {
    #[zeroize(skip)]
    pk_seed: U256,
    sk_seed: U256,
    sk_prf: U256,
    #[zeroize(skip)]
    pk_root: U256,
    #[zeroize(skip)]
    top_subtree: merkle::CachedSubtree,
}

#[cfg(feature = "std")]
impl SphincsKeypair {
    /// Derive a pure post-quantum SPHINCS- C7 keypair from a 64-byte master seed
    /// (e.g., output of PBKDF2-HMAC-SHA512 on a 24-word BIP-39 mnemonic).
    pub fn from_master_seed(master_seed: &[u8]) -> Result<Self, String> {
        let (pk_seed, sk_seed, sk_prf) = derive_seed_keys(master_seed).map_err(String::from)?;

        let top_subtree = merkle::CachedSubtree::build(pk_seed, sk_seed, 1, 0);
        let pk_root = top_subtree.root();

        if pk_seed == hash::ZERO || pk_root == hash::ZERO {
            return Err("Degenerate SPHINCS- C7 keypair (zero pk_seed or pk_root)".into());
        }

        Ok(Self {
            pk_seed,
            sk_seed,
            sk_prf,
            pk_root,
            top_subtree,
        })
    }

    /// Derive directly from a normalized BIP-39 mnemonic string using PBKDF2-HMAC-SHA512 (600,000 iters).
    pub fn from_mnemonic(mnemonic: &str) -> Result<Self, String> {
        let mut derived = [0u8; 64];
        pbkdf2_hmac::<Sha512>(mnemonic.as_bytes(), KDF_SALT_V2, KDF_ITERATIONS, &mut derived);
        let kp = Self::from_master_seed(&derived);
        derived.zeroize();
        kp
    }

    /// Canonical 32-byte identity commitment: pkSeed[0..16] || pkRoot[0..16].
    pub fn commitment(&self) -> [u8; 32] {
        hash::pack_commitment(self.pk_seed, self.pk_root)
    }

    pub fn pk_seed(&self) -> U256 {
        self.pk_seed
    }

    pub fn pk_root(&self) -> U256 {
        self.pk_root
    }

    /// Sign an arbitrary 32-byte digest with an explicit 32-byte `H_msg` domain separator.
    pub fn sign_with_domain(
        &self,
        message: &[u8; 32],
        hmsg_domain: &[u8; 32],
    ) -> Result<Vec<u8>, String> {
        let msg = hash::u256_from_be(message);

        // 1. Secret-keyed R grinding using isolated `sk_prf` for FORS+C forced-zero
        let (r, digest) =
            fors::grind_r_with_domain(self.pk_seed, self.sk_prf, self.pk_root, msg, hmsg_domain)?;

        // 2. Extract 24-bit hypertree index
        let ht_idx = (hash::u256_shr(&digest, K * A) & ((1u64 << H) - 1)) as usize;

        // 3. Sign FORS+C (streaming TreeHash, ~544 B RAM)
        let (fors_secrets, fors_auth_paths, fors_pk) =
            fors::sign_fors(self.pk_seed, self.sk_seed, digest)?;

        // 4. Sign 2-layer hypertree
        let mut sig = Vec::with_capacity(SIG_SIZE);

        // Pack R (16 B)
        sig.extend_from_slice(&hash::u256_to_be(r)[..N]);
        // Pack FORS secrets (8 * 16 = 128 B)
        for &s in &fors_secrets {
            sig.extend_from_slice(&hash::u256_to_be(s)[..N]);
        }
        // Pack FORS auth paths (7 * 16 * 16 = 1,792 B)
        for path in &fors_auth_paths {
            for &node in path {
                sig.extend_from_slice(&hash::u256_to_be(node)[..N]);
            }
        }

        // Layer 0 (bottom subtree — streamed in 416 B RAM)
        let idx_leaf0 = ht_idx & ((1 << SUBTREE_H) - 1);
        let idx_tree0 = (ht_idx >> SUBTREE_H) as u64;
        let (sigma0, count0) =
            wots::sign(self.pk_seed, self.sk_seed, 0, idx_tree0, idx_leaf0 as u32, fors_pk)?;
        let (auth0, root0) =
            merkle::stream_subtree_auth(self.pk_seed, self.sk_seed, 0, idx_tree0, idx_leaf0);

        for &s in &sigma0 {
            sig.extend_from_slice(&hash::u256_to_be(s)[..N]);
        }
        sig.extend_from_slice(&count0.to_be_bytes());
        for &node in &auth0 {
            sig.extend_from_slice(&hash::u256_to_be(node)[..N]);
        }

        // Layer 1 (top subtree — O(1) from cached top_subtree!)
        let idx_leaf1 = (idx_tree0 as usize) & ((1 << SUBTREE_H) - 1);
        let (sigma1, count1) =
            wots::sign(self.pk_seed, self.sk_seed, 1, 0, idx_leaf1 as u32, root0)?;
        let auth1 = self.top_subtree.auth_path(idx_leaf1);

        for &s in &sigma1 {
            sig.extend_from_slice(&hash::u256_to_be(s)[..N]);
        }
        sig.extend_from_slice(&count1.to_be_bytes());
        for &node in &auth1 {
            sig.extend_from_slice(&hash::u256_to_be(node)[..N]);
        }

        debug_assert_eq!(sig.len(), SIG_SIZE);

        // Self-verify before returning (defense against fault injection / memory corruption)
        if !verify_with_domain(&self.commitment(), message, &sig, hmsg_domain) {
            return Err("SPHINCS- C7 self-verification failed".into());
        }

        Ok(sig)
    }

    /// Sign an arbitrary 32-byte digest directly (raw / ERC-7913 compatibility domain `0xFF..FF`).
    pub fn sign_raw(&self, message: &[u8; 32]) -> Result<Vec<u8>, String> {
        self.sign_with_domain(message, &HMSG_DOMAIN_RAW)
    }

    /// Sign an ERC-4337 UserOperation hash bound to (chain_id, zk_nonce) using disjoint
    /// `HMSG_DOMAIN_USEROP` (cannot collide with raw/ERC-7913 or EIP-1271 signatures).
    pub fn sign_user_op(
        &self,
        chain_id: u64,
        zk_nonce: u64,
        user_op_hash: &[u8; 32],
    ) -> Result<Vec<u8>, String> {
        let msg = hash::u256_to_be(hash::domain_message_hash(chain_id, zk_nonce, user_op_hash));
        self.sign_with_domain(&msg, &HMSG_DOMAIN_USEROP)
    }

    /// Sign an EIP-1271 digest bound to (chain_id, account_address) using disjoint
    /// `HMSG_DOMAIN_EIP1271` (cannot collide with raw/ERC-7913 or UserOp signatures).
    pub fn sign_eip1271(
        &self,
        chain_id: u64,
        account: &[u8; 20],
        digest: &[u8; 32],
    ) -> Result<Vec<u8>, String> {
        let msg = hash::u256_to_be(hash::eip1271_message_hash(chain_id, account, digest));
        self.sign_with_domain(&msg, &HMSG_DOMAIN_EIP1271)
    }
}

#[inline(always)]
fn read_n_bytes(slice: &[u8]) -> U256 {
    [
        u64::from_be_bytes(slice[0..8].try_into().unwrap()),
        u64::from_be_bytes(slice[8..16].try_into().unwrap()),
        0,
        0,
    ]
}

/// Native Rust verifier with explicit 32-byte `H_msg` domain tag matching SphincsC7Validator.sol.
pub fn verify_with_domain(
    commitment: &[u8; 32],
    message: &[u8; 32],
    sig: &[u8],
    hmsg_domain: &[u8; 32],
) -> bool {
    if sig.len() != SIG_SIZE {
        return false;
    }
    let (pk_seed, pk_root) = hash::unpack_commitment(commitment);
    if pk_seed == hash::ZERO || pk_root == hash::ZERO {
        return false;
    }

    let r = read_n_bytes(&sig[0..N]);
    let msg = hash::u256_from_be(message);
    let digest = hash::h_msg_with_domain(pk_seed, pk_root, r, msg, hmsg_domain);

    let mut secrets = [hash::ZERO; K];
    for i in 0..K {
        let off = FORS_START + i * N;
        secrets[i] = read_n_bytes(&sig[off..off + N]);
    }

    let mut auth_paths = [[hash::ZERO; A]; K - 1];
    for i in 0..(K - 1) {
        for h in 0..A {
            let off = AUTH_START + (i * A + h) * N;
            auth_paths[i][h] = read_n_bytes(&sig[off..off + N]);
        }
    }

    let Some(mut current_node) = fors::pk_from_sig(pk_seed, digest, &secrets, &auth_paths) else {
        return false;
    };

    let mut idx_tree = (hash::u256_shr(&digest, K * A) & ((1u64 << H) - 1)) as usize;
    let mut off = HT_START;

    for layer in 0..D {
        let idx_leaf = idx_tree & ((1 << SUBTREE_H) - 1);
        idx_tree >>= SUBTREE_H;

        let mut sigma = [hash::ZERO; L];
        for i in 0..L {
            sigma[i] = read_n_bytes(&sig[off + i * N..off + (i + 1) * N]);
        }
        let count_off = off + L * N;
        let count = u32::from_be_bytes(sig[count_off..count_off + 4].try_into().unwrap());
        let auth_off = count_off + 4;
        let mut auth = [hash::ZERO; SUBTREE_H];
        for h in 0..SUBTREE_H {
            auth[h] = read_n_bytes(&sig[auth_off + h * N..auth_off + (h + 1) * N]);
        }

        let Some(wots_pk) = wots::pk_from_sig(
            pk_seed,
            layer as u32,
            idx_tree as u64,
            idx_leaf as u32,
            current_node,
            &sigma,
            count,
        ) else {
            return false;
        };

        current_node =
            merkle::root_from_auth(pk_seed, layer as u32, idx_tree as u64, wots_pk, idx_leaf, &auth);
        off = auth_off + SUBTREE_H * N;
    }

    current_node == pk_root
}

/// Native Rust verifier for raw / ERC-7913 domain (`0xFF..FF`).
pub fn verify_raw(commitment: &[u8; 32], message: &[u8; 32], sig: &[u8]) -> bool {
    verify_with_domain(commitment, message, sig, &HMSG_DOMAIN_RAW)
}

/// Verify a domain-separated ERC-4337 UserOp signature (`HMSG_DOMAIN_USEROP`).
pub fn verify_user_op(
    commitment: &[u8; 32],
    chain_id: u64,
    zk_nonce: u64,
    user_op_hash: &[u8; 32],
    sig: &[u8],
) -> bool {
    let msg = hash::u256_to_be(hash::domain_message_hash(chain_id, zk_nonce, user_op_hash));
    verify_with_domain(commitment, &msg, sig, &HMSG_DOMAIN_USEROP)
}

/// Verify a domain-separated EIP-1271 signature (`HMSG_DOMAIN_EIP1271`).
pub fn verify_eip1271(
    commitment: &[u8; 32],
    chain_id: u64,
    account: &[u8; 20],
    digest: &[u8; 32],
    sig: &[u8],
) -> bool {
    let msg = hash::u256_to_be(hash::eip1271_message_hash(chain_id, account, digest));
    verify_with_domain(commitment, &msg, sig, &HMSG_DOMAIN_EIP1271)
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn keygen_sign_verify_roundtrip_and_tamper() {
        let t0 = Instant::now();
        let kp = SphincsKeypair::from_master_seed(&[0x42u8; 64]).expect("keygen");
        let keygen_ms = t0.elapsed().as_millis();

        let commitment = kp.commitment();
        let user_op_hash = [0xABu8; 32];

        let t1 = Instant::now();
        let sig = kp.sign_user_op(42161, 0, &user_op_hash).expect("sign");
        let sign_ms = t1.elapsed().as_millis();

        println!(
            "SPHINCS- C7 native: keygen={}ms, sign={}ms, sig_len={} bytes",
            keygen_ms,
            sign_ms,
            sig.len()
        );

        assert_eq!(sig.len(), SIG_SIZE);
        assert!(verify_user_op(&commitment, 42161, 0, &user_op_hash, &sig));

        // Wrong nonce fails
        assert!(!verify_user_op(&commitment, 42161, 1, &user_op_hash, &sig));
        // Wrong chain fails
        assert!(!verify_user_op(&commitment, 8453, 0, &user_op_hash, &sig));
        // Wrong message fails
        let mut bad_msg = user_op_hash;
        bad_msg[0] ^= 1;
        assert!(!verify_user_op(&commitment, 42161, 0, &bad_msg, &sig));
        // Wrong commitment fails
        let mut bad_com = commitment;
        bad_com[31] ^= 1;
        assert!(!verify_user_op(&bad_com, 42161, 0, &user_op_hash, &sig));
        // Tampered signature byte fails
        for idx in [0, 16, 144, 1936, 2624, 3703] {
            let mut bad_sig = sig.clone();
            bad_sig[idx] ^= 0x01;
            assert!(
                !verify_user_op(&commitment, 42161, 0, &user_op_hash, &bad_sig),
                "tamper at byte {idx} must fail"
            );
        }
        // Truncated/extended signature fails
        assert!(!verify_user_op(&commitment, 42161, 0, &user_op_hash, &sig[..3703]));
        assert!(!verify_user_op(&commitment, 42161, 0, &user_op_hash, &[]));

        // Cross-protocol oracle attack regression: a raw/ERC-7913 signature over
        // domain_message_hash(chainId, zkNonce, userOpHash) MUST NOT verify as a UserOp!
        let domain_msg = hash::u256_to_be(hash::domain_message_hash(42161, 0, &user_op_hash));
        let raw_sig = kp.sign_raw(&domain_msg).expect("raw sign");
        assert!(verify_raw(&commitment, &domain_msg, &raw_sig));
        assert!(
            !verify_user_op(&commitment, 42161, 0, &user_op_hash, &raw_sig),
            "raw/ERC-7913 signature MUST NOT replay as a ZK-ACE UserOp signature"
        );
        assert!(
            !verify_raw(&commitment, &domain_msg, &sig),
            "UserOp signature MUST NOT replay as a raw/ERC-7913 signature"
        );
    }

    #[test]
    fn compact_no_std_signer_matches_cached_keypair_bit_for_bit() {
        let seed = [0x42u8; 64];
        let cached = SphincsKeypair::from_master_seed(&seed).expect("cached keygen");
        let compact = SphincsCompactSigner::from_master_seed(&seed).expect("compact keygen");
        assert_eq!(compact.commitment(), cached.commitment());

        let msg = [0xCDu8; 32];
        let cached_sig = cached.sign_user_op(42161, 7, &msg).expect("cached sign");
        let mut compact_sig = [0u8; SIG_SIZE];
        compact
            .sign_user_op_into(42161, 7, &msg, &mut compact_sig)
            .expect("compact sign");
        assert_eq!(compact_sig.as_slice(), cached_sig.as_slice());
        assert!(verify_user_op(&compact.commitment(), 42161, 7, &msg, &compact_sig));
    }

    #[test]
    fn compact_eip1271_matches_cached_and_binds_the_account() {
        // Reuse the existing compact signer unit-test fixture.
        let seed = [0x42u8; 64];
        let cached = SphincsKeypair::from_master_seed(&seed).unwrap();
        let compact = SphincsCompactSigner::from_master_seed(&seed).unwrap();
        let account = [0x11; 20];
        let digest = [0xcc; 32];
        let mut out = [0u8; SIG_SIZE];
        compact.sign_eip1271_into(42161, &account, &digest, &mut out).unwrap();
        assert_eq!(out.as_slice(), cached.sign_eip1271(42161, &account, &digest).unwrap());
        assert!(verify_eip1271(&cached.commitment(), 42161, &account, &digest, &out));
        assert!(!verify_eip1271(&cached.commitment(), 42161, &[0x22; 20], &digest, &out));
    }

    #[test]
    fn print_solidity_test_vector() {
        let kp = SphincsKeypair::from_master_seed(&[0x11u8; 64]).expect("keygen");
        let commitment = kp.commitment();
        let user_op_hash = [0x22u8; 32];
        let sig = kp.sign_user_op(42161, 0, &user_op_hash).expect("sign");
        assert!(verify_user_op(&commitment, 42161, 0, &user_op_hash, &sig));
        println!("COMMITMENT=0x{}", hex::encode(commitment));
        println!("SIG_LEN={}", sig.len());
    }
}

#[cfg(test)]
#[test]
fn verifies_public_contract_vectors_with_or_without_std() {
    let mut commitment = [0u8; 32];
    let mut signature = [0u8; SIG_SIZE];
    macro_rules! fixture {
        ($name:literal, $out:expr) => {{
            let src = include_str!(concat!("../../../contracts/test/fixtures/sphincs/", $name, ".hex"));
            hex::decode_to_slice(src.trim().strip_prefix("0x").unwrap(), $out).unwrap();
        }};
    }
    fixture!("commitment", &mut commitment);
    fixture!("sig_nonce0", &mut signature);
    assert!(verify_user_op(&commitment, 42161, 0, &[0xaa; 32], &signature));
    fixture!("sig_eip1271", &mut signature);
    assert!(verify_eip1271(&commitment, 42161, &[0x11; 20], &[0xcc; 32], &signature));
}
