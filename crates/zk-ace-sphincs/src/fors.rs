//! Streaming-TreeHash FORS+C for SPHINCS- C7 (k=8, a=16, forced-zero tree 7).
//!
//! Uses only ~512 bytes of stack RAM per FORS tree (O(A) instead of O(2^A)),
//! avoiding 16 MB+ heap allocations in browser WASM!

use crate::hash::{self, U256};
use crate::params::*;
use zeroize::Zeroize;

/// Derive FORS leaf secret (stack allocated, zeroized).
#[inline(always)]
pub fn fors_secret(sk_seed: U256, tree_idx: u32, leaf_idx: u32, ht_idx: u32) -> U256 {
    let mut buf = [0u8; 48];
    hash::write_u256_be(&mut buf[0..32], sk_seed);
    buf[32..36].copy_from_slice(b"fors");
    buf[36..40].copy_from_slice(&ht_idx.to_be_bytes());
    buf[40..44].copy_from_slice(&tree_idx.to_be_bytes());
    buf[44..48].copy_from_slice(&leaf_idx.to_be_bytes());
    let res = hash::mask_n(hash::keccak256(&buf));
    buf.zeroize();
    res
}

/// Streaming TreeHash for a single FORS tree of height A=16.
/// Simultaneously computes:
/// - the root of the tree,
/// - the target leaf's secret, and
/// - the A=16 authentication path siblings for `target_leaf`.
///
/// Memory usage: O(A) = 17 * 32 = 544 bytes on stack!
fn stream_fors_tree(
    seed: U256,
    sk_seed: U256,
    tree_idx: u32,
    ht_idx: u32,
    target_leaf: usize,
) -> (U256, [U256; A], U256) {
    let idx_leaf0 = ht_idx & ((1u32 << SUBTREE_H) - 1);
    let idx_tree0 = (ht_idx >> SUBTREE_H) as u64;

    let mut stack: [U256; A + 1] = [hash::ZERO; A + 1];
    let mut heights: [usize; A + 1] = [0; A + 1];
    let mut sp: usize = 0;

    let mut target_secret = hash::ZERO;
    let mut auth_path = [hash::ZERO; A];

    // Precompute sibling node indices at each height h in 0..A:
    // At height h, target's ancestor index is (target_leaf >> h), so sibling is ((target_leaf >> h) ^ 1).
    let mut target_sibs = [0usize; A];
    for h in 0..A {
        target_sibs[h] = (target_leaf >> h) ^ 1;
    }

    for j in 0..FORS_LEAVES {
        let mut secret = fors_secret(sk_seed, tree_idx, j as u32, ht_idx);
        if j == target_leaf {
            target_secret = secret;
        }
        let leaf_adrs = hash::make_adrs(0, idx_tree0, 3, idx_leaf0, 0, (tree_idx << A) | (j as u32));
        let mut node = hash::th(seed, leaf_adrs, secret);
        secret.zeroize();

        let mut h = 0usize;
        let mut node_idx = j;

        if node_idx == target_sibs[0] {
            auth_path[0] = node;
        }

        while sp > 0 && heights[sp - 1] == h {
            sp -= 1;
            let left = stack[sp];
            let parent_idx = node_idx >> 1;
            let ti = (tree_idx << (A - 1 - h)) | (parent_idx as u32);
            let adrs = hash::make_adrs(0, idx_tree0, 3, idx_leaf0, (h + 1) as u32, ti);
            node = hash::th_pair(seed, adrs, left, node);
            h += 1;
            node_idx = parent_idx;
            if h < A && node_idx == target_sibs[h] {
                auth_path[h] = node;
            }
        }

        stack[sp] = node;
        heights[sp] = h;
        sp += 1;
    }

    debug_assert_eq!(sp, 1);
    debug_assert_eq!(heights[0], A);
    (target_secret, auth_path, stack[0])
}

/// Grind secret-keyed deterministic randomizer R using dedicated `sk_prf` (isolated from `sk_seed`)
/// and bound to `hmsg_domain`, until the last FORS index (bits 112..127) == 0.
/// Expected iterations for A=16: ~65,536 (~20 ms in Rust/WASM).
pub fn grind_r_with_domain(
    seed: U256,
    sk_prf: U256,
    root: U256,
    message: U256,
    hmsg_domain: &[u8; 32],
) -> Result<(U256, U256), &'static str> {
    let a_mask = (1u64 << A) - 1;
    let last_shift = (K - 1) * A; // 7 * 16 = 112

    // 32 (sk_prf) + 7 ("R_grind") + 32 (hmsg_domain) + 32 (message) + 4 (nonce) = 107 bytes
    let mut r_buf = [0u8; 32 + 7 + 32 + 32 + 4];
    hash::write_u256_be(&mut r_buf[0..32], sk_prf);
    r_buf[32..39].copy_from_slice(b"R_grind");
    r_buf[39..71].copy_from_slice(hmsg_domain);
    hash::write_u256_be(&mut r_buf[71..103], message);

    let mut h_buf = [0u8; 160];
    hash::write_u256_be(&mut h_buf[0..32], seed);
    hash::write_u256_be(&mut h_buf[32..64], root);
    hash::write_u256_be(&mut h_buf[96..128], message);
    h_buf[128..160].copy_from_slice(hmsg_domain);

    for nonce in 0..10_000_000u32 {
        r_buf[103..107].copy_from_slice(&nonce.to_be_bytes());
        let r = hash::mask_n(hash::keccak256(&r_buf));
        hash::write_u256_be(&mut h_buf[64..96], r);
        let digest = hash::keccak256(&h_buf);

        if (hash::u256_shr(&digest, last_shift) & a_mask) == 0 {
            r_buf.zeroize();
            return Ok((r, digest));
        }
    }

    r_buf.zeroize();
    Err("FORS+C R grinding failed")
}

pub fn grind_r(seed: U256, sk_prf: U256, root: U256, message: U256) -> Result<(U256, U256), &'static str> {
    grind_r_with_domain(seed, sk_prf, root, message, &HMSG_DOMAIN_RAW)
}

/// Sign FORS+C: returns (secrets[8], auth_paths[7][16], fors_pk).
pub fn sign_fors(
    seed: U256,
    sk_seed: U256,
    digest: U256,
) -> Result<([U256; K], [[U256; A]; K - 1], U256), &'static str> {
    let a_mask = (1u64 << A) - 1;
    let mut indices = [0usize; K];
    for i in 0..K {
        indices[i] = (hash::u256_shr(&digest, i * A) & a_mask) as usize;
    }
    if indices[K - 1] != 0 {
        return Err("FORS+C forced-zero violated");
    }

    let ht_idx = (hash::u256_shr(&digest, K * A) & ((1u64 << H) - 1)) as u32;
    let idx_leaf0 = ht_idx & ((1u32 << SUBTREE_H) - 1);
    let idx_tree0 = (ht_idx >> SUBTREE_H) as u64;

    let mut secrets = [hash::ZERO; K];
    let mut auth_paths = [[hash::ZERO; A]; K - 1];
    let mut roots = [hash::ZERO; K];

    // K-1 = 7 normal trees via streaming TreeHash (544 B RAM!)
    for t in 0..(K - 1) {
        let (sec, path, root) = stream_fors_tree(seed, sk_seed, t as u32, ht_idx, indices[t]);
        secrets[t] = sec;
        auth_paths[t] = path;
        roots[t] = root;
    }

    // Last tree (t = 7, forced-zero index 0): deterministic secret for leaf 0,
    // hashed once under FORS_TREE(height=0, word3 = 7 << 16).
    let last_secret = fors_secret(sk_seed, (K - 1) as u32, 0, ht_idx);
    let last_adrs = hash::make_adrs(0, idx_tree0, 3, idx_leaf0, 0, ((K - 1) as u32) << A);
    secrets[K - 1] = last_secret;
    roots[K - 1] = hash::th(seed, last_adrs, last_secret);

    let roots_adrs = hash::make_adrs(0, idx_tree0, 4, idx_leaf0, 0, 0);
    let fors_pk = hash::th_multi_8(seed, roots_adrs, &roots);

    Ok((secrets, auth_paths, fors_pk))
}

/// Recompute FORS+C public key from signature components (verifier path).
pub fn pk_from_sig(
    seed: U256,
    digest: U256,
    secrets: &[U256; K],
    auth_paths: &[[U256; A]; K - 1],
) -> Option<U256> {
    let a_mask = (1u64 << A) - 1;
    if (hash::u256_shr(&digest, (K - 1) * A) & a_mask) != 0 {
        return None;
    }

    let ht_idx = (hash::u256_shr(&digest, K * A) & ((1u64 << H) - 1)) as u32;
    let idx_leaf0 = ht_idx & ((1u32 << SUBTREE_H) - 1);
    let idx_tree0 = (ht_idx >> SUBTREE_H) as u64;

    let mut roots = [hash::ZERO; K];
    for i in 0..(K - 1) {
        let tree_idx = (hash::u256_shr(&digest, i * A) & a_mask) as u32;
        let leaf_adrs = hash::make_adrs(0, idx_tree0, 3, idx_leaf0, 0, ((i as u32) << A) | tree_idx);
        let mut node = hash::th(seed, leaf_adrs, secrets[i]);

        let mut path_idx = tree_idx;
        for h in 0..A {
            let parent_idx = path_idx >> 1;
            let ti = ((i as u32) << (A - 1 - h)) | parent_idx;
            let adrs = hash::make_adrs(0, idx_tree0, 3, idx_leaf0, (h + 1) as u32, ti);
            node = if (path_idx & 1) == 0 {
                hash::th_pair(seed, adrs, node, auth_paths[i][h])
            } else {
                hash::th_pair(seed, adrs, auth_paths[i][h], node)
            };
            path_idx = parent_idx;
        }
        roots[i] = node;
    }

    let last_adrs = hash::make_adrs(0, idx_tree0, 3, idx_leaf0, 0, ((K - 1) as u32) << A);
    roots[K - 1] = hash::th(seed, last_adrs, secrets[K - 1]);

    let roots_adrs = hash::make_adrs(0, idx_tree0, 4, idx_leaf0, 0, 0);
    Some(hash::th_multi_8(seed, roots_adrs, &roots))
}
