//! Compact, canonical, deduplicated-Merkle Solidity proof encoding for ZK-ACE STARK v2.
//!
//! Fixes all v1 encoding & verifier security/efficiency flaws:
//! - Every Goldilocks base element is packed as tight 8-byte BE u64 (4x smaller than v1's 32B padding,
//!   and eliminates CRT high-bit overflow forgery!).
//! - Dead header fields (O_Z, O_CC, O_DC, O_FC = 3,840 B) and redundant leaf hashes are removed.
//! - Query and FRI positions are omitted because the verifier derives the exact sorted sets from Fiat-Shamir.
//! - Full 1-layer FRI folding (factor=4) + verified `friCom1 == keccak256(remainder_le_bytes)`.
//! - Level-by-level deduplicated batch Merkle siblings (~3x smaller Merkle proofs, ~2.5x fewer Keccaks).
//!
//! Binary layout:
//!   [0..32]      traceRoot (bytes32)
//!   [32..64]     constraintRoot (bytes32)
//!   [64..96]     friCom0 (bytes32, Merkle root of 512 FRI layer-0 4-element cosets)
//!   [96..128]    friCom1 (bytes32, keccak256 of 32 LE ext remainder coeffs)
//!   [128..136]   powNonce (u64 BE)
//!   [136..616]   OOD frame (480 B): trace_cur[8] || trace_next[8] || constr_cur[7] || constr_next[7]
//!                (each QuadExt = 16 B = e0_be8 || e1_be8)
//!   [616..1128]  FRI remainder (512 B): 32 QuadExt elements (reversed Horner order, 16 B each)
//!   [1128..]     Query openings in ascending `pos` order (numQ * 176 B):
//!                  trace_row[8] (64 B = 8 * u64 BE) || constraint_row[7] (112 B = 7 * 16 B)
//!                FRI layer-0 cosets in ascending `folded_pos` order (numFolded * 64 B):
//!                  coset[4] (64 B = 4 * 16 B)
//!                Deduplicated Merkle siblings:
//!                  trace_siblings (depth 11) || constraint_siblings (depth 11) || fri0_siblings (depth 9)

use winterfell::crypto::{
    BatchMerkleProof, DefaultRandomCoin, Digest, ElementHasher, Hasher, MerkleTree, RandomCoin,
};
use winterfell::math::fields::f64::BaseElement;
use winterfell::math::ToElements;
use winterfell::Proof;

use crate::air::{
    ZkAcePublicInputs, NUM_BOUNDARY_ASSERTIONS, NUM_CONSTRAINT_COMPOSITION_COLUMNS,
    NUM_TRANSITION_CONSTRAINTS, TRACE_LENGTH, TRACE_WIDTH,
};
use crate::keccak_hasher::{KeccakDigest, KeccakHash};
use crate::prover::default_proof_options;

type B = BaseElement;
type E = winterfell::math::fields::QuadExtension<B>;

pub const LDE_DOMAIN_SIZE: usize = TRACE_LENGTH * 16; // 2048
pub const TRACE_MERKLE_DEPTH: usize = 11; // log2(2048)
pub const FRI0_DOMAIN_SIZE: usize = LDE_DOMAIN_SIZE / 4; // 512
pub const FRI0_MERKLE_DEPTH: usize = 9; // log2(512)
pub const FRI_FOLDING_FACTOR: usize = 4;
pub const FRI_REMAINDER_LEN: usize = 32;
pub const NUM_CONSTRAINT_COEFFS: usize = NUM_TRANSITION_CONSTRAINTS + NUM_BOUNDARY_ASSERTIONS; // 16
pub const NUM_DEEP_COEFFS: usize = TRACE_WIDTH + NUM_CONSTRAINT_COMPOSITION_COLUMNS; // 15

fn encode_u64_be(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_be_bytes());
}

fn encode_ext_be(buf: &mut Vec<u8>, e: E) {
    let bases = e.to_base_elements();
    encode_u64_be(buf, bases[0].as_int());
    encode_u64_be(buf, bases[1].as_int());
}

fn require_len(actual: usize, expected: usize, label: &str) -> Result<(), String> {
    if actual == expected {
        Ok(())
    } else {
        Err(format!("{label}: got {actual}, expected {expected}"))
    }
}

/// Winterfell's `fold_positions` order: `pos % folded_domain_size`, deduplicated preserving first-seen order.
fn winterfell_fold_positions(positions: &[usize], folded_domain_size: usize) -> Vec<usize> {
    let mut out = Vec::new();
    for &p in positions {
        let fp = p % folded_domain_size;
        if !out.contains(&fp) {
            out.push(fp);
        }
    }
    out
}

/// Level-by-level canonical deduplicated batch Merkle proof encoder.
/// `positions` MUST be strictly increasing. Returns `(sibling_bytes, computed_root)`.
fn encode_batch_merkle_siblings(
    positions: &[usize],
    leaves: &[KeccakDigest],
    openings: &[(KeccakDigest, Vec<KeccakDigest>)],
    depth: usize,
) -> Result<(Vec<u8>, KeccakDigest), String> {
    if positions.is_empty() || positions.len() != leaves.len() || positions.len() != openings.len() {
        return Err("invalid batch merkle inputs".into());
    }
    for w in positions.windows(2) {
        if w[0] >= w[1] {
            return Err("batch merkle positions must be strictly ascending".into());
        }
    }

    let mut cur: Vec<(usize, KeccakDigest, usize)> = positions
        .iter()
        .enumerate()
        .map(|(qi, &pos)| (pos, leaves[qi], qi))
        .collect();
    let mut siblings_out = Vec::new();

    for level in 0..depth {
        let mut next = Vec::with_capacity(cur.len());
        let mut i = 0;
        while i < cur.len() {
            let (idx, h, src) = cur[i];
            if (idx & 1) == 0 && i + 1 < cur.len() && cur[i + 1].0 == idx + 1 {
                let parent = KeccakHash::merge(&[h, cur[i + 1].1]);
                next.push((idx >> 1, parent, src));
                i += 2;
            } else {
                let sib = *openings[src]
                    .1
                    .get(level)
                    .ok_or_else(|| format!("missing merkle sibling at level {level}"))?;
                siblings_out.extend_from_slice(&sib.as_bytes());
                let parent = if (idx & 1) == 0 {
                    KeccakHash::merge(&[h, sib])
                } else {
                    KeccakHash::merge(&[sib, h])
                };
                next.push((idx >> 1, parent, src));
                i += 1;
            }
        }
        cur = next;
    }

    require_len(cur.len(), 1, "batch merkle final root count")?;
    Ok((siblings_out, cur[0].1))
}

/// Encode a native Winterfell STARK v2 proof into the compact canonical Solidity calldata format.
pub fn encode_solidity_proof(
    proof: &Proof,
    public_inputs: &ZkAcePublicInputs,
) -> Result<Vec<u8>, String> {
    let options = default_proof_options();
    let trace_info = proof.trace_info();
    require_len(trace_info.width(), TRACE_WIDTH, "trace width")?;
    require_len(trace_info.length(), TRACE_LENGTH, "trace length")?;

    let lde_domain_size = proof.lde_domain_size();
    require_len(lde_domain_size, LDE_DOMAIN_SIZE, "LDE domain size")?;

    let fri_options = options.to_fri_options();
    let num_fri_layers = fri_options.num_fri_layers(lde_domain_size);
    require_len(num_fri_layers, 1, "num FRI folding layers")?;

    let num_trace_segments = trace_info.num_segments();
    let (trace_coms, constraint_com, fri_coms) = proof
        .commitments
        .clone()
        .parse::<KeccakHash>(num_trace_segments, num_fri_layers)
        .map_err(|e| format!("parse commitments: {e}"))?;
    require_len(fri_coms.len(), 2, "FRI commitments count")?;

    let (trace_ood, constraint_ood) = proof
        .ood_frame
        .clone()
        .parse::<E>(TRACE_WIDTH, 0, NUM_CONSTRAINT_COMPOSITION_COLUMNS)
        .map_err(|e| format!("parse OOD frame: {e}"))?;

    let ood_trace_current: Vec<E> = trace_ood.current_row().to_vec();
    let ood_trace_next: Vec<E> = trace_ood.next_row().to_vec();
    let ood_constraint_current: Vec<E> = constraint_ood.current_row().to_vec();
    let ood_constraint_next: Vec<E> = constraint_ood.next_row().to_vec();

    // Winterfell OOD digest order: trace_cur ++ constr_cur ++ trace_next ++ constr_next
    let mut ood_elems = Vec::with_capacity(2 * (TRACE_WIDTH + NUM_CONSTRAINT_COMPOSITION_COLUMNS));
    ood_elems.extend_from_slice(&ood_trace_current);
    ood_elems.extend_from_slice(&ood_constraint_current);
    ood_elems.extend_from_slice(&ood_trace_next);
    ood_elems.extend_from_slice(&ood_constraint_next);
    let ood_digest = KeccakHash::hash_elements(&ood_elems);

    // Reconstruct Fiat-Shamir transcript exactly matching Winterfell 0.13.1
    let mut coin_seed: Vec<B> = proof.context.to_elements();
    coin_seed.append(&mut public_inputs.to_elements());
    let mut coin = DefaultRandomCoin::<KeccakHash>::new(&coin_seed);

    coin.reseed(trace_coms[0]);
    for _ in 0..NUM_CONSTRAINT_COEFFS {
        let _: E = coin.draw().map_err(|e| format!("draw cc: {e}"))?;
    }

    coin.reseed(constraint_com);
    let _z: E = coin.draw().map_err(|e| format!("draw z: {e}"))?;

    coin.reseed(ood_digest);
    for _ in 0..NUM_DEEP_COEFFS {
        let _: E = coin.draw().map_err(|e| format!("draw dc: {e}"))?;
    }

    for fc in &fri_coms {
        coin.reseed(*fc);
        let _: E = coin.draw().map_err(|e| format!("draw fri alpha: {e}"))?;
    }

    let pow_nonce = proof.pow_nonce;
    let num_queries = proof.num_unique_queries as usize;
    let positions = coin
        .draw_integers(options.num_queries(), lde_domain_size, pow_nonce)
        .map_err(|e| format!("draw positions: {e}"))?;

    let mut unique_pos = positions;
    unique_pos.sort_unstable();
    unique_pos.dedup();
    require_len(unique_pos.len(), num_queries, "unique query count")?;

    // Parse trace and constraint queries
    let (trace_batch, trace_states): (BatchMerkleProof<KeccakHash>, _) = proof.trace_queries[0]
        .clone()
        .parse::<B, KeccakHash, MerkleTree<KeccakHash>>(lde_domain_size, num_queries, TRACE_WIDTH)
        .map_err(|e| format!("parse trace queries: {e}"))?;

    let (constraint_batch, constraint_evals): (BatchMerkleProof<KeccakHash>, _) = proof
        .constraint_queries
        .clone()
        .parse::<E, KeccakHash, MerkleTree<KeccakHash>>(
            lde_domain_size,
            num_queries,
            NUM_CONSTRAINT_COMPOSITION_COLUMNS,
        )
        .map_err(|e| format!("parse constraint queries: {e}"))?;

    let trace_leaves: Vec<KeccakDigest> = trace_states
        .rows()
        .map(|r| KeccakHash::hash_elements(r))
        .collect();
    let constraint_leaves: Vec<KeccakDigest> = constraint_evals
        .rows()
        .map(|r| KeccakHash::hash_elements(r))
        .collect();

    let trace_openings = trace_batch
        .into_openings(&trace_leaves, &unique_pos)
        .map_err(|e| format!("trace openings: {e}"))?;
    let constraint_openings = constraint_batch
        .into_openings(&constraint_leaves, &unique_pos)
        .map_err(|e| format!("constraint openings: {e}"))?;

    // Parse FRI layer 0 (folding factor 4 -> 512 folded cosets)
    let (fri_layer_queries, fri_layer_proofs) = proof
        .fri_proof
        .clone()
        .parse_layers::<E, KeccakHash, MerkleTree<KeccakHash>>(lde_domain_size, FRI_FOLDING_FACTOR)
        .map_err(|e| format!("parse FRI layers: {e}"))?;
    require_len(fri_layer_queries.len(), 1, "FRI layer queries count")?;
    require_len(fri_layer_proofs.len(), 1, "FRI layer proofs count")?;

    let folded_pos_wf = winterfell_fold_positions(&unique_pos, FRI0_DOMAIN_SIZE);
    let num_folded = folded_pos_wf.len();
    require_len(
        fri_layer_queries[0].len(),
        num_folded * FRI_FOLDING_FACTOR,
        "FRI layer 0 elements",
    )?;

    let fri_cosets_wf: Vec<[E; FRI_FOLDING_FACTOR]> = fri_layer_queries[0]
        .chunks_exact(FRI_FOLDING_FACTOR)
        .map(|c| [c[0], c[1], c[2], c[3]])
        .collect();
    let fri_leaves_wf: Vec<KeccakDigest> = fri_cosets_wf
        .iter()
        .map(|coset| KeccakHash::hash_elements(coset))
        .collect();
    let fri_openings_wf = fri_layer_proofs[0]
        .clone()
        .into_openings(&fri_leaves_wf, &folded_pos_wf)
        .map_err(|e| format!("FRI layer 0 openings: {e}"))?;

    // Sort FRI layer 0 entries by ascending folded_pos to match Solidity's canonical order
    let mut fri_order: Vec<usize> = (0..num_folded).collect();
    fri_order.sort_unstable_by_key(|&i| folded_pos_wf[i]);
    let folded_pos_sorted: Vec<usize> = fri_order.iter().map(|&i| folded_pos_wf[i]).collect();
    let fri_cosets_sorted: Vec<[E; FRI_FOLDING_FACTOR]> =
        fri_order.iter().map(|&i| fri_cosets_wf[i]).collect();
    let fri_leaves_sorted: Vec<KeccakDigest> =
        fri_order.iter().map(|&i| fri_leaves_wf[i]).collect();
    let fri_openings_sorted: Vec<(KeccakDigest, Vec<KeccakDigest>)> =
        fri_order.iter().map(|&i| fri_openings_wf[i].clone()).collect();

    // Parse & verify FRI remainder matches fri_coms[1]
    let fri_remainder: Vec<E> = proof
        .fri_proof
        .parse_remainder()
        .map_err(|e| format!("parse FRI remainder: {e}"))?;
    require_len(fri_remainder.len(), FRI_REMAINDER_LEN, "FRI remainder len")?;
    let rem_digest = KeccakHash::hash_elements(&fri_remainder);
    if rem_digest != fri_coms[1] {
        return Err("FRI remainder digest != fri_coms[1]".into());
    }

    // Build deduplicated batch Merkle sibling streams and self-verify every root
    let (trace_sibs, trace_root_check) = encode_batch_merkle_siblings(
        &unique_pos,
        &trace_leaves,
        &trace_openings,
        TRACE_MERKLE_DEPTH,
    )?;
    if trace_root_check != trace_coms[0] {
        return Err("trace batch merkle root mismatch".into());
    }

    let (constr_sibs, constr_root_check) = encode_batch_merkle_siblings(
        &unique_pos,
        &constraint_leaves,
        &constraint_openings,
        TRACE_MERKLE_DEPTH,
    )?;
    if constr_root_check != constraint_com {
        return Err("constraint batch merkle root mismatch".into());
    }

    let (fri0_sibs, fri0_root_check) = encode_batch_merkle_siblings(
        &folded_pos_sorted,
        &fri_leaves_sorted,
        &fri_openings_sorted,
        FRI0_MERKLE_DEPTH,
    )?;
    if fri0_root_check != fri_coms[0] {
        return Err("FRI layer 0 batch merkle root mismatch".into());
    }

    // Assemble compact binary proof
    let mut out = Vec::with_capacity(
        136 + 480 + 512 + num_queries * 176 + num_folded * 64 + trace_sibs.len() + constr_sibs.len() + fri0_sibs.len(),
    );

    // Header (136 B)
    out.extend_from_slice(&trace_coms[0].as_bytes());
    out.extend_from_slice(&constraint_com.as_bytes());
    out.extend_from_slice(&fri_coms[0].as_bytes());
    out.extend_from_slice(&fri_coms[1].as_bytes());
    encode_u64_be(&mut out, pow_nonce);
    require_len(out.len(), 136, "header")?;

    // OOD frame (480 B)
    for &e in &ood_trace_current {
        encode_ext_be(&mut out, e);
    }
    for &e in &ood_trace_next {
        encode_ext_be(&mut out, e);
    }
    for &e in &ood_constraint_current {
        encode_ext_be(&mut out, e);
    }
    for &e in &ood_constraint_next {
        encode_ext_be(&mut out, e);
    }
    require_len(out.len(), 616, "OOD frame")?;

    // FRI remainder (512 B)
    for &e in &fri_remainder {
        encode_ext_be(&mut out, e);
    }
    require_len(out.len(), 1128, "FRI remainder")?;

    // Per-query trace + constraint evaluations in ascending `pos` order (numQ * 176 B)
    for qi in 0..num_queries {
        let trace_row = trace_states.get_row(qi);
        for &val in trace_row.iter() {
            encode_u64_be(&mut out, val.as_int());
        }
        let constraint_row = constraint_evals.get_row(qi);
        for &cval in constraint_row.iter() {
            encode_ext_be(&mut out, cval);
        }
    }

    // Per-folded-position FRI layer-0 cosets in ascending `folded_pos` order (numFolded * 64 B)
    for coset in &fri_cosets_sorted {
        for &val in coset.iter() {
            encode_ext_be(&mut out, val);
        }
    }

    // Deduplicated batch Merkle siblings (trace || constraint || fri0)
    out.extend_from_slice(&trace_sibs);
    out.extend_from_slice(&constr_sibs);
    out.extend_from_slice(&fri0_sibs);

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::air::MODE_USEROP;
    use crate::prover::{compute_public_inputs, ZkAceProver, ZkAceWitness};
    use winterfell::math::{FieldElement, StarkField};
    use winterfell::Prover;

    #[test]
    fn encode_compact_v2_proof_and_verify_zk_defeats_lagrange() {
        let secret = [0x42u8; 32];
        let witness = ZkAceWitness::from_secret_bytes(&secret, 42161, 0, MODE_USEROP);
        let rev0_true = witness.rev_elements()[0];
        let tx_hash = [
            BaseElement::new(0xAAAA_BBBB_CCCC_DDDDu64),
            BaseElement::new(0x1111_2222_3333_4444u64),
            BaseElement::new(0x5555_6666_7777_8888u64),
            BaseElement::new(0x9999_0000_AAAA_BBBBu64),
        ];
        let pi = compute_public_inputs(&witness, tx_hash);
        let prover = ZkAceProver::new(default_proof_options(), pi.clone());
        let trace = prover.build_trace(&witness);
        let proof = prover.prove(trace).expect("prove");

        let encoded = encode_solidity_proof(&proof, &pi).expect("encode");
        println!("STARK v2 compact Solidity proof size: {} bytes ({:.2} KB)", encoded.len(), encoded.len() as f64 / 1024.0);
        assert!(encoded.len() < 32_000, "v2 proof should be ~25-28 KB, got {}", encoded.len());

        // Print exact Winterfell AirContext elements & field constants for Solidity verifier!
        let ctx_elems: Vec<B> = proof.context.to_elements();
        println!("CTX_ELEMS_LEN={}", ctx_elems.len());
        for (i, e) in ctx_elems.iter().enumerate() {
            println!("CTX[{i}] = 0x{:016x} (LE: 0x{})", e.as_int(), hex::encode(e.as_int().to_le_bytes()));
        }
        let g_trace = B::get_root_of_unity(TRACE_LENGTH.ilog2());
        let g_lde = B::get_root_of_unity(LDE_DOMAIN_SIZE.ilog2());
        let w4 = g_lde.exp((LDE_DOMAIN_SIZE / 4) as u64);
        let g_fri1 = g_lde.exp(4u64);
        let inv_128 = B::new(128).inv();
        let inv_4 = B::new(4).inv();
        println!("G_TRACE = {}", g_trace.as_int());
        println!("G_LDE   = {}", g_lde.as_int());
        println!("W4      = {}", w4.as_int());
        println!("G_FRI1  = {}", g_fri1.as_int());
        println!("G_31    = {}", g_trace.exp(31u64).as_int());
        println!("G_127   = {}", g_trace.exp(127u64).as_int());
        println!("INV_128 = {}", inv_128.as_int());
        println!("INV_4   = {}", inv_4.as_int());

        // Security regression test: attempt v1's Lagrange key extraction attack on all revealed query points!
        // Because the trace polynomial has degree 127 (96 random blinding rows) and only <= 36 points are revealed,
        // interpolating a degree-(numQ-1) polynomial from the revealed points MUST NOT recover REV[0]!
        let options = default_proof_options();
        let mut coin_seed: Vec<B> = proof.context.to_elements();
        coin_seed.append(&mut pi.to_elements());
        let mut coin = DefaultRandomCoin::<KeccakHash>::new(&coin_seed);
        let (trace_coms, constraint_com, fri_coms) = proof.commitments.clone().parse::<KeccakHash>(1, 1).unwrap();
        let (trace_ood, constraint_ood) = proof.ood_frame.clone().parse::<E>(TRACE_WIDTH, 0, 7).unwrap();
        let mut ood_elems = Vec::new();
        ood_elems.extend_from_slice(trace_ood.current_row());
        ood_elems.extend_from_slice(constraint_ood.current_row());
        ood_elems.extend_from_slice(trace_ood.next_row());
        ood_elems.extend_from_slice(constraint_ood.next_row());
        let ood_digest = KeccakHash::hash_elements(&ood_elems);
        coin.reseed(trace_coms[0]);
        for _ in 0..NUM_CONSTRAINT_COEFFS { let _: E = coin.draw().unwrap(); }
        coin.reseed(constraint_com);
        let _: E = coin.draw().unwrap();
        coin.reseed(ood_digest);
        for _ in 0..NUM_DEEP_COEFFS { let _: E = coin.draw().unwrap(); }
        for fc in &fri_coms { coin.reseed(*fc); let _: E = coin.draw().unwrap(); }
        let mut pos = coin.draw_integers(options.num_queries(), LDE_DOMAIN_SIZE, proof.pow_nonce).unwrap();
        pos.sort_unstable();
        pos.dedup();
        let (_, trace_states) = proof.trace_queries[0]
            .clone()
            .parse::<B, KeccakHash, MerkleTree<KeccakHash>>(LDE_DOMAIN_SIZE, pos.len(), TRACE_WIDTH)
            .unwrap();

        let xs: Vec<B> = pos.iter().map(|&p| B::GENERATOR * g_lde.exp(p as u64)).collect();
        let ys: Vec<B> = (0..pos.len()).map(|i| trace_states.get_row(i)[0]).collect();
        // Lagrange evaluate at x = 1 (row 0)
        let mut recovered = B::ZERO;
        for i in 0..xs.len() {
            let mut num = B::ONE;
            let mut den = B::ONE;
            for j in 0..xs.len() {
                if i == j { continue; }
                num *= B::ONE - xs[j];
                den *= xs[i] - xs[j];
            }
            recovered += ys[i] * num * den.inv();
        }
        assert_ne!(
            recovered, rev0_true,
            "Lagrange interpolation of revealed queries MUST NOT recover private REV[0]!"
        );
    }
}
