//! Zero-allocation Keccak-256 tweakable hash primitives matching SphincsC7Validator.sol.
//!
//! Uses FIPS 205 §4.2 uncompressed 32-byte ADRS layout:
//!   bytes  0.. 4  layer address (u32 BE)
//!   bytes  4..16  tree address (96-bit BE; low 64 bits used)
//!   bytes 16..20  type (u32 BE): 0=WOTS_HASH, 1=WOTS_PK, 2=TREE, 3=FORS_TREE, 4=FORS_ROOTS
//!   bytes 20..24  word1 (key_pair_address or 0)
//!   bytes 24..28  word2 (chain_address or tree_height or 0)
//!   bytes 28..32  word3 (hash_address or tree_index or 0)

use sha2::{Digest, Sha256};
use tiny_keccak::{Hasher, Keccak};

/// Standard SHA-256 digest (used for BIP-39 checksum validation in offline/embedded signers).
#[inline(always)]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub type U256 = [u64; 4]; // Big-endian word order: [0] = MSW

pub const ZERO: U256 = [0; 4];
pub const HMSG_DOMAIN: [u8; 32] = crate::params::HMSG_DOMAIN_RAW;

#[inline(always)]
pub fn u256_from_be(bytes: &[u8; 32]) -> U256 {
    [
        u64::from_be_bytes(bytes[0..8].try_into().unwrap()),
        u64::from_be_bytes(bytes[8..16].try_into().unwrap()),
        u64::from_be_bytes(bytes[16..24].try_into().unwrap()),
        u64::from_be_bytes(bytes[24..32].try_into().unwrap()),
    ]
}

#[inline(always)]
pub fn u256_to_be(val: U256) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&val[0].to_be_bytes());
    out[8..16].copy_from_slice(&val[1].to_be_bytes());
    out[16..24].copy_from_slice(&val[2].to_be_bytes());
    out[24..32].copy_from_slice(&val[3].to_be_bytes());
    out
}

#[inline(always)]
pub fn write_u256_be(dst: &mut [u8], val: U256) {
    dst[0..8].copy_from_slice(&val[0].to_be_bytes());
    dst[8..16].copy_from_slice(&val[1].to_be_bytes());
    dst[16..24].copy_from_slice(&val[2].to_be_bytes());
    dst[24..32].copy_from_slice(&val[3].to_be_bytes());
}

#[inline(always)]
pub fn mask_n(val: U256) -> U256 {
    [val[0], val[1], 0, 0]
}

#[inline(always)]
pub fn keccak256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    hasher.update(data);
    let mut out = [0u8; 32];
    hasher.finalize(&mut out);
    out
}

#[inline(always)]
pub fn keccak256(data: &[u8]) -> U256 {
    u256_from_be(&keccak256_bytes(data))
}

#[inline(always)]
pub fn keccak_3x32(a: U256, b: U256, c: U256) -> U256 {
    let mut buf = [0u8; 96];
    write_u256_be(&mut buf[0..32], a);
    write_u256_be(&mut buf[32..64], b);
    write_u256_be(&mut buf[64..96], c);
    keccak256(&buf)
}

#[inline(always)]
pub fn keccak_4x32(a: U256, b: U256, c: U256, d: U256) -> U256 {
    let mut buf = [0u8; 128];
    write_u256_be(&mut buf[0..32], a);
    write_u256_be(&mut buf[32..64], b);
    write_u256_be(&mut buf[64..96], c);
    write_u256_be(&mut buf[96..128], d);
    keccak256(&buf)
}

#[inline(always)]
pub fn make_adrs(layer: u32, tree: u64, atype: u32, w1: u32, w2: u32, w3: u32) -> U256 {
    [
        (layer as u64) << 32,
        tree,
        ((atype as u64) << 32) | (w1 as u64),
        ((w2 as u64) << 32) | (w3 as u64),
    ]
}

#[inline(always)]
pub fn th(seed: U256, adrs: U256, input: U256) -> U256 {
    mask_n(keccak_3x32(seed, adrs, input))
}

#[inline(always)]
pub fn th_pair(seed: U256, adrs: U256, left: U256, right: U256) -> U256 {
    mask_n(keccak_4x32(seed, adrs, left, right))
}

/// Compress 8 FORS roots (320 bytes total, stack allocated).
#[inline(always)]
pub fn th_multi_8(seed: U256, adrs: U256, values: &[U256; 8]) -> U256 {
    let mut buf = [0u8; 64 + 8 * 32];
    write_u256_be(&mut buf[0..32], seed);
    write_u256_be(&mut buf[32..64], adrs);
    for (i, &v) in values.iter().enumerate() {
        write_u256_be(&mut buf[64 + i * 32..96 + i * 32], v);
    }
    mask_n(keccak256(&buf))
}

/// Compress 43 WOTS endpoints (1440 bytes total, stack allocated).
#[inline(always)]
pub fn th_multi_43(seed: U256, adrs: U256, values: &[U256; 43]) -> U256 {
    let mut buf = [0u8; 64 + 43 * 32];
    write_u256_be(&mut buf[0..32], seed);
    write_u256_be(&mut buf[32..64], adrs);
    for (i, &v) in values.iter().enumerate() {
        write_u256_be(&mut buf[64 + i * 32..96 + i * 32], v);
    }
    mask_n(keccak256(&buf))
}

/// H_msg(seed, root, R, message, hmsg_domain) — 160 bytes with explicit cross-protocol domain tag.
#[inline(always)]
pub fn h_msg_with_domain(
    seed: U256,
    root: U256,
    r: U256,
    message: U256,
    hmsg_domain: &[u8; 32],
) -> U256 {
    let mut buf = [0u8; 160];
    write_u256_be(&mut buf[0..32], seed);
    write_u256_be(&mut buf[32..64], root);
    write_u256_be(&mut buf[64..96], r);
    write_u256_be(&mut buf[96..128], message);
    buf[128..160].copy_from_slice(hmsg_domain);
    keccak256(&buf)
}

/// H_msg(seed, root, R, message, 0xFF..FF) — raw / ERC-7913 compatibility domain.
#[inline(always)]
pub fn h_msg(seed: U256, root: U256, r: U256, message: U256) -> U256 {
    h_msg_with_domain(seed, root, r, message, &HMSG_DOMAIN)
}

/// Fast chain hash with fixed stack buffer.
#[inline(always)]
pub fn chain_hash(seed: U256, adrs: U256, mut val: U256, start_pos: u32, steps: u32) -> U256 {
    if steps == 0 {
        return val;
    }
    let mut buf = [0u8; 96];
    write_u256_be(&mut buf[0..32], seed);
    write_u256_be(&mut buf[32..64], adrs);
    for step in 0..steps {
        let pos = start_pos + step;
        buf[60..64].copy_from_slice(&pos.to_be_bytes());
        write_u256_be(&mut buf[64..96], val);
        val = mask_n(keccak256(&buf));
    }
    val
}

#[inline(always)]
pub fn set_chain_index(mut adrs: U256, idx: u32) -> U256 {
    adrs[3] = (adrs[3] & 0x0000_0000_FFFF_FFFF) | ((idx as u64) << 32);
    adrs
}

#[inline(always)]
pub fn u256_shr(val: &U256, bits: usize) -> u64 {
    if bits >= 256 {
        return 0;
    }
    let word_idx = bits / 64;
    let bit_idx = bits % 64;
    let be_word_idx = 3 - word_idx;
    if bit_idx == 0 {
        val[be_word_idx]
    } else if be_word_idx == 0 {
        val[0] >> bit_idx
    } else {
        (val[be_word_idx] >> bit_idx) | (val[be_word_idx - 1] << (64 - bit_idx))
    }
}

#[inline(always)]
pub fn u256_from_u32(val: u32) -> U256 {
    [0, 0, 0, val as u64]
}

/// Pack canonical (pkSeed, pkRoot) into a single 32-byte commitment:
/// commitment[0..16] = pkSeed[0..16], commitment[16..32] = pkRoot[0..16].
#[inline(always)]
pub fn pack_commitment(pk_seed: U256, pk_root: U256) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&pk_seed[0].to_be_bytes());
    out[8..16].copy_from_slice(&pk_seed[1].to_be_bytes());
    out[16..24].copy_from_slice(&pk_root[0].to_be_bytes());
    out[24..32].copy_from_slice(&pk_root[1].to_be_bytes());
    out
}

/// Unpack a 32-byte commitment into canonical top-aligned (pkSeed, pkRoot).
#[inline(always)]
pub fn unpack_commitment(commitment: &[u8; 32]) -> (U256, U256) {
    let pk_seed = [
        u64::from_be_bytes(commitment[0..8].try_into().unwrap()),
        u64::from_be_bytes(commitment[8..16].try_into().unwrap()),
        0,
        0,
    ];
    let pk_root = [
        u64::from_be_bytes(commitment[16..24].try_into().unwrap()),
        u64::from_be_bytes(commitment[24..32].try_into().unwrap()),
        0,
        0,
    ];
    (pk_seed, pk_root)
}

/// Domain-separated message hash matching SphincsC7Validator.sol:
/// keccak256("ZK-ACE:SPHINCS-C7:v2" || uint256(chainId) || uint256(zkNonce) || userOpHash)
pub fn domain_message_hash(chain_id: u64, zk_nonce: u64, user_op_hash: &[u8; 32]) -> U256 {
    let mut buf = [0u8; 20 + 32 + 32 + 32];
    buf[0..20].copy_from_slice(crate::params::USEROP_DOMAIN_TAG);
    buf[44..52].copy_from_slice(&chain_id.to_be_bytes());
    buf[76..84].copy_from_slice(&zk_nonce.to_be_bytes());
    buf[84..116].copy_from_slice(user_op_hash);
    keccak256(&buf)
}

/// Domain-separated EIP-1271 message hash matching SphincsC7Validator.sol:
/// keccak256("ZK-ACE:EIP1271:SPHINCS-C7:v2" || uint256(chainId) || address(account) || digest)
pub fn eip1271_message_hash(chain_id: u64, account: &[u8; 20], digest: &[u8; 32]) -> U256 {
    let mut buf = [0u8; 28 + 32 + 20 + 32];
    buf[0..28].copy_from_slice(crate::params::EIP1271_DOMAIN_TAG);
    buf[52..60].copy_from_slice(&chain_id.to_be_bytes());
    buf[60..80].copy_from_slice(account);
    buf[80..112].copy_from_slice(digest);
    keccak256(&buf)
}
