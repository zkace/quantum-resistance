//! Zero-allocation WOTS+C for SPHINCS- C7 (w=8, l=43, target_sum=151).

use crate::hash::{self, U256};
use crate::params::*;
use zeroize::Zeroize;

/// Derive WOTS secret key for chain i (stack allocated, zero heap allocs).
#[inline(always)]
pub fn wots_secret(sk_seed: U256, layer: u32, tree: u64, kp: u32, chain_idx: u32) -> U256 {
    let mut buf = [0u8; 80];
    hash::write_u256_be(&mut buf[0..32], sk_seed);
    buf[32..36].copy_from_slice(b"wots");
    buf[36..40].copy_from_slice(&layer.to_be_bytes());
    // bytes 40..72: tree as 32-byte BE (top 24 bytes zero)
    buf[64..72].copy_from_slice(&tree.to_be_bytes());
    buf[72..76].copy_from_slice(&kp.to_be_bytes());
    buf[76..80].copy_from_slice(&chain_idx.to_be_bytes());
    let res = hash::mask_n(hash::keccak256(&buf));
    buf.zeroize();
    res
}

/// Compute WOTS digest: keccak256(seed || wotsAdrs || msgHash || count).
#[inline(always)]
pub fn wots_digest(seed: U256, layer: u32, tree: u64, kp: u32, msg_hash: U256, count: u32) -> U256 {
    let adrs = hash::make_adrs(layer, tree, 0, kp, 0, 0);
    hash::keccak_4x32(seed, adrs, msg_hash, hash::u256_from_u32(count))
}

#[inline(always)]
pub fn extract_digits(d: &U256) -> [u8; L] {
    let mut digits = [0u8; L];
    for i in 0..L {
        digits[i] = (hash::u256_shr(d, i * LOG_W) & W_MASK) as u8;
    }
    digits
}

/// Find counter such that sum of 43 base-8 digits == TARGET_SUM (151).
/// Expected iterations: ~38.
pub fn find_count(
    seed: U256,
    layer: u32,
    tree: u64,
    kp: u32,
    msg_hash: U256,
) -> Result<(u32, U256, [u8; L]), &'static str> {
    let adrs = hash::make_adrs(layer, tree, 0, kp, 0, 0);
    let mut buf = [0u8; 128];
    hash::write_u256_be(&mut buf[0..32], seed);
    hash::write_u256_be(&mut buf[32..64], adrs);
    hash::write_u256_be(&mut buf[64..96], msg_hash);

    for count in 0..10_000_000u32 {
        buf[124..128].copy_from_slice(&count.to_be_bytes());
        let d = hash::keccak256(&buf);
        let digits = extract_digits(&d);
        let sum: usize = digits.iter().map(|&x| x as usize).sum();
        if sum == TARGET_SUM {
            return Ok((count, d, digits));
        }
    }
    Err("WOTS+C count grinding failed")
}

/// Compute only the WOTS+C public key (compressed 43 chain endpoints). Zero heap allocations.
pub fn keygen_pk_only(seed: U256, sk_seed: U256, layer: u32, tree: u64, kp: u32) -> U256 {
    let base_adrs = hash::make_adrs(layer, tree, 0, kp, 0, 0);
    let mut pk_elements = [hash::ZERO; L];

    for i in 0..L {
        let mut sk_i = wots_secret(sk_seed, layer, tree, kp, i as u32);
        let chain_adrs = hash::set_chain_index(base_adrs, i as u32);
        pk_elements[i] = hash::chain_hash(seed, chain_adrs, sk_i, 0, (W - 1) as u32);
        sk_i.zeroize();
    }

    let pk_adrs = hash::make_adrs(layer, tree, 1, kp, 0, 0);
    hash::th_multi_43(seed, pk_adrs, &pk_elements)
}

/// Sign with a single WOTS+C keypair (computes secrets on demand and zeroizes them immediately).
pub fn sign(
    seed: U256,
    sk_seed: U256,
    layer: u32,
    tree: u64,
    kp: u32,
    msg_hash: U256,
) -> Result<([U256; L], u32), &'static str> {
    let (count, _d, digits) = find_count(seed, layer, tree, kp, msg_hash)?;
    let base_adrs = hash::make_adrs(layer, tree, 0, kp, 0, 0);
    let mut sigma = [hash::ZERO; L];

    for i in 0..L {
        let mut sk_i = wots_secret(sk_seed, layer, tree, kp, i as u32);
        let chain_adrs = hash::set_chain_index(base_adrs, i as u32);
        sigma[i] = hash::chain_hash(seed, chain_adrs, sk_i, 0, digits[i] as u32);
        sk_i.zeroize();
    }

    Ok((sigma, count))
}

/// Recover WOTS+C public key from (sigma, count, msg_hash). Returns None if digit sum invalid.
pub fn pk_from_sig(
    seed: U256,
    layer: u32,
    tree: u64,
    kp: u32,
    msg_hash: U256,
    sigma: &[U256; L],
    count: u32,
) -> Option<U256> {
    let d = wots_digest(seed, layer, tree, kp, msg_hash, count);
    let digits = extract_digits(&d);
    let sum: usize = digits.iter().map(|&x| x as usize).sum();
    if sum != TARGET_SUM {
        return None;
    }

    let base_adrs = hash::make_adrs(layer, tree, 0, kp, 0, 0);
    let mut pk_elements = [hash::ZERO; L];
    for i in 0..L {
        let chain_adrs = hash::set_chain_index(base_adrs, i as u32);
        let steps = (W - 1 - digits[i] as usize) as u32;
        pk_elements[i] = hash::chain_hash(seed, chain_adrs, sigma[i], digits[i] as u32, steps);
    }

    let pk_adrs = hash::make_adrs(layer, tree, 1, kp, 0, 0);
    Some(hash::th_multi_43(seed, pk_adrs, &pk_elements))
}
