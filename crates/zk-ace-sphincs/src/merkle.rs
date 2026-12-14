//! Streaming & cached Merkle tree utilities for SPHINCS- C7 subtrees (SUBTREE_H = 12).

use crate::hash::{self, U256};
use crate::params::*;
use crate::wots;

/// Cached Merkle tree for the top subtree (layer = 1, tree = 0).
/// Stores all 2^(SUBTREE_H+1) - 1 = 8,191 nodes (~262 KB) so top-layer
/// auth paths are O(1) instant on every signature!
#[cfg(feature = "std")]
pub struct CachedSubtree {
    levels: Vec<Vec<U256>>,
}

#[cfg(feature = "std")]
impl CachedSubtree {
    pub fn build(seed: U256, sk_seed: U256, layer: u32, tree: u64) -> Self {
        let mut leaves = Vec::with_capacity(SUBTREE_LEAVES);
        for kp in 0..SUBTREE_LEAVES {
            leaves.push(wots::keygen_pk_only(seed, sk_seed, layer, tree, kp as u32));
        }

        let mut levels = Vec::with_capacity(SUBTREE_H + 1);
        levels.push(leaves);
        for h in 0..SUBTREE_H {
            let prev = &levels[h];
            let mut next = Vec::with_capacity(prev.len() / 2);
            for j in (0..prev.len()).step_by(2) {
                let parent_idx = (j / 2) as u32;
                let adrs = hash::make_adrs(layer, tree, 2, 0, (h + 1) as u32, parent_idx);
                next.push(hash::th_pair(seed, adrs, prev[j], prev[j + 1]));
            }
            levels.push(next);
        }
        Self { levels }
    }

    pub fn root(&self) -> U256 {
        self.levels[SUBTREE_H][0]
    }

    pub fn auth_path(&self, leaf_idx: usize) -> [U256; SUBTREE_H] {
        let mut path = [hash::ZERO; SUBTREE_H];
        let mut idx = leaf_idx;
        for h in 0..SUBTREE_H {
            path[h] = self.levels[h][idx ^ 1];
            idx >>= 1;
        }
        path
    }
}

/// Streaming TreeHash for a bottom subtree (layer = 0, arbitrary `tree`).
/// Computes (auth_path, root) using only O(SUBTREE_H) = 416 bytes of stack RAM!
pub fn stream_subtree_auth(
    seed: U256,
    sk_seed: U256,
    layer: u32,
    tree: u64,
    target_leaf: usize,
) -> ([U256; SUBTREE_H], U256) {
    let mut stack: [U256; SUBTREE_H + 1] = [hash::ZERO; SUBTREE_H + 1];
    let mut heights: [usize; SUBTREE_H + 1] = [0; SUBTREE_H + 1];
    let mut sp: usize = 0;

    let mut auth_path = [hash::ZERO; SUBTREE_H];
    let mut target_sibs = [0usize; SUBTREE_H];
    for h in 0..SUBTREE_H {
        target_sibs[h] = (target_leaf >> h) ^ 1;
    }

    for kp in 0..SUBTREE_LEAVES {
        let mut node = wots::keygen_pk_only(seed, sk_seed, layer, tree, kp as u32);
        let mut h = 0usize;
        let mut node_idx = kp;

        if node_idx == target_sibs[0] {
            auth_path[0] = node;
        }

        while sp > 0 && heights[sp - 1] == h {
            sp -= 1;
            let left = stack[sp];
            let parent_idx = node_idx >> 1;
            let adrs = hash::make_adrs(layer, tree, 2, 0, (h + 1) as u32, parent_idx as u32);
            node = hash::th_pair(seed, adrs, left, node);
            h += 1;
            node_idx = parent_idx;
            if h < SUBTREE_H && node_idx == target_sibs[h] {
                auth_path[h] = node;
            }
        }

        stack[sp] = node;
        heights[sp] = h;
        sp += 1;
    }

    debug_assert_eq!(sp, 1);
    debug_assert_eq!(heights[0], SUBTREE_H);
    (auth_path, stack[0])
}

/// Recompute Merkle root from leaf + auth path (verifier path).
pub fn root_from_auth(
    seed: U256,
    layer: u32,
    tree: u64,
    mut node: U256,
    leaf_idx: usize,
    auth_path: &[U256; SUBTREE_H],
) -> U256 {
    let mut idx = leaf_idx;
    for h in 0..SUBTREE_H {
        let parent_idx = idx >> 1;
        let adrs = hash::make_adrs(layer, tree, 2, 0, (h + 1) as u32, parent_idx as u32);
        node = if (idx & 1) == 0 {
            hash::th_pair(seed, adrs, node, auth_path[h])
        } else {
            hash::th_pair(seed, adrs, auth_path[h], node)
        };
        idx = parent_idx;
    }
    node
}
