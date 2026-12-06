// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "./IStarkVerifier.sol";
import "./GoldilocksField.sol";

/// @title StarkVerifier (DEPRECATED / UNSAFE v1 — DO NOT DEPLOY)
/// @notice SECURITY WARNING: This v1 verifier contains critical vulnerabilities found during internal audit:
///         (1) non-blinded 32-row trace leaks private secret via Lagrange interpolation after 1 tx,
///         (2) _writeLE64 uint64 truncation allows CRT proof forgery,
///         (3) friRoot is never checked against O_REM,
///         (4) uses 64-bit PQ secret entropy and 85 KB proofs (~10.46M gas).
///         Use SphincsC7Validator (96k gas) or StarkVerifierV2 (128-row CSPRNG-blinded True-ZK) instead.
/// @dev Legacy v1 contract retained only for historical test reproducibility.
contract StarkVerifier is IStarkVerifier {
    using Goldilocks for uint256;

    uint256 constant P = 18446744069414584321;
    uint256 constant NUM_QUERIES = 44;
    uint256 constant GRINDING_BITS = 20;
    uint256 constant LDE_DOMAIN_SIZE = 512;
    uint256 constant TRACE_WIDTH = 20;
    uint256 constant POSEIDON_WIDTH = 8;
    uint256 constant TRACE_LENGTH = 32;
    uint256 constant MERKLE_DEPTH = 9;
    uint256 constant G_TRACE = 64; // primitive 32nd root of unity
    uint256 constant G_LDE = 6434636298004421797; // primitive 512th root of unity
    uint256 constant DOMAIN_OFFSET = 7;
    uint256 constant INV_32 = 17870283317245378561;
    uint256 constant NUM_PUB_INPUTS = 17;
    uint256 constant NUM_TRANSITION_CONSTRAINTS = 20;
    uint256 constant NUM_BOUNDARY_ASSERTIONS = 10;
    uint256 constant NUM_CONSTRAINT_COMPOSITION_COLUMNS = 7;
    uint256 constant NUM_CONSTRAINT_COEFFS = 30; // 20 transition + 10 boundary
    uint256 constant NUM_DEEP_COEFFS = 27; // 20 trace + 7 constraint columns
    uint256 constant FRI_REMAINDER_LEN = 32;

    // Proof layout offsets
    uint256 constant O_TRACE = 0;
    uint256 constant O_CONSTR = 32;
    uint256 constant O_FRI = 64;
    uint256 constant O_OOD_DIGEST = 96;
    uint256 constant O_POW = 128;
    // OOD Frame: (20 trace current + 20 trace next + 7 constraint current + 7 constraint next)
    // = 54 ext elements × 64 bytes = 3456
    uint256 constant O_OOD = 160;
    // z: 64 bytes
    uint256 constant O_Z = 3616;
    // Constraint coeffs: 30 ext × 64 = 1920
    uint256 constant O_CC = 3680;
    // DEEP coeffs: 27 ext × 64 = 1728
    uint256 constant O_DC = 5600;
    // Remainder: 32 ext × 64 = 2048
    uint256 constant O_REM = 7328;
    // Field constants: 4 × 32 = 128
    uint256 constant O_FC = 9376;
    // numQ: 32
    uint256 constant O_NQ = 9504;
    // Query data
    uint256 constant O_QD = 9536;
    // Per-query: position(32) + traceLeaf(32) + constraintLeaf(32) + tracePath(288) + constraintPath(288)
    //          + traceEvals(20×32=640) + constraintEval(7×64=448) = 1760
    uint256 constant QSZ = 1760;

    error GrindingFailed();
    error OodCheckFailed();
    error MerkleCheckFailed(uint256 q);
    error RemainderCheckFailed(uint256 q);
    error QueryCountInvalid();
    error QueryPositionMismatch(uint256 q);
    error OodDigestMismatch();

    // ═══════════════════════════════════════
    //  Random Coin: draw a Goldilocks element
    // ═══════════════════════════════════════
    // Winterfell: loop { counter++; h = keccak(seed || counter_LE); val = first 8 bytes LE; if val < P: return }
    function _draw(bytes32 seed, uint256 counter) internal pure returns (uint256 val, uint256 newCounter) {
        for (uint256 i = 0; i < 100; i++) {
            counter++;
            bytes32 h = keccak256(abi.encodePacked(seed, _toLE(uint64(counter))));
            val = uint256(_swapEndian64(uint64(bytes8(h))));
            if (val < P) return (val, counter);
        }
        revert("draw failed");
    }

    // Draw an extension field element: single hash, take first 16 bytes as 2 LE u64
    // Matches Winterfell: draw() calls next(), takes ELEMENT_BYTES=16, tries from_random_bytes
    function _drawExt(bytes32 seed, uint256 counter) internal pure returns (uint256 e0, uint256 e1, uint256 newCounter) {
        for (uint256 i = 0; i < 100; i++) {
            counter++;
            bytes32 h = keccak256(abi.encodePacked(seed, _toLE(uint64(counter))));
            // Parse first 16 bytes as 2 LE u64 values (matches Winterfell ELEMENT_BYTES=16)
            // bytes32 layout: byte[0] at bits 255..248, byte[31] at bits 7..0
            uint256 hval = uint256(h);
            e0 = uint256(_swapEndian64(uint64(hval >> 192))); // bytes 0-7 BE → LE
            e1 = uint256(_swapEndian64(uint64(hval >> 128))); // bytes 8-15 BE → LE
            if (e0 < P && e1 < P) return (e0, e1, counter);
        }
        revert("drawExt failed");
    }

    /// @inheritdoc IStarkVerifier
    function verifyProof(
        bytes calldata proof,
        uint64[17] calldata publicInputs
    ) external pure override returns (bool) {
        for (uint256 i = 0; i < NUM_PUB_INPUTS; i++) {
            if (uint256(publicInputs[i]) >= P) return false;
        }

        bytes32 traceRoot = bytes32(proof[O_TRACE:O_TRACE+32]);
        bytes32 constraintRoot = bytes32(proof[O_CONSTR:O_CONSTR+32]);
        bytes32 friRoot = bytes32(proof[O_FRI:O_FRI+32]);
        uint64 powNonce = uint64(uint256(bytes32(proof[O_POW:O_POW+32])));

        // ═══════════════════════════════════
        //  1. Fiat-Shamir + Derive Challenges
        // ═══════════════════════════════════
        // Context encodes: trace_info, proof_options, num_constraints.
        // The exact bytes must match Winterfell's serialization of AirContext.
        bytes32 seed = keccak256(abi.encodePacked(
            bytes8(0x0014000000000000), bytes8(0x2000000000000000),
            bytes8(0x0100000000000000), bytes8(0xffffffff00000000),
            bytes8(0x1e00000000000000), bytes8(0x101f080200000000),
            bytes8(0x1400000000000000), bytes8(0x2c00000000000000),
            _toLE(publicInputs[0]), _toLE(publicInputs[1]),
            _toLE(publicInputs[2]), _toLE(publicInputs[3]),
            _toLE(publicInputs[4]), _toLE(publicInputs[5]),
            _toLE(publicInputs[6]), _toLE(publicInputs[7]),
            _toLE(publicInputs[8]), _toLE(publicInputs[9]),
            _toLE(publicInputs[10]), _toLE(publicInputs[11]),
            _toLE(publicInputs[12]), _toLE(publicInputs[13]),
            _toLE(publicInputs[14]), _toLE(publicInputs[15]),
            _toLE(publicInputs[16])
        ));

        // Reseed with trace commitment
        seed = keccak256(abi.encodePacked(seed, traceRoot));

        // Draw constraint composition coefficients FROM TRANSCRIPT
        // (20 transition + 10 boundary)
        uint256 counter = 0;
        uint256[2][30] memory cc;
        for (uint256 i = 0; i < NUM_CONSTRAINT_COEFFS; i++) {
            (cc[i][0], cc[i][1], counter) = _drawExt(seed, counter);
        }

        // Reseed with constraint commitment
        seed = keccak256(abi.encodePacked(seed, constraintRoot));
        counter = 0;

        // Draw OOD point z FROM TRANSCRIPT
        uint256 z0; uint256 z1;
        (z0, z1, counter) = _drawExt(seed, counter);

        // ═══════════════════════════════════
        //  2. Recompute OOD Digest
        // ═══════════════════════════════════
        // Hash all OOD extension elements (same order as Winterfell).
        // Proof layout: trace_current, trace_next, constraint_current, constraint_next.
        // Winterfell digest order: trace_current ++ constraint_current ++ trace_next ++ constraint_next.
        // Each ext element serialized as 2 LE u64 = 16 bytes
        {
            bytes memory oodBytes = new bytes(
                2 * (TRACE_WIDTH + NUM_CONSTRAINT_COMPOSITION_COLUMNS) * 16
            );
            uint256 constraintCurrentIndex = 2 * TRACE_WIDTH;
            uint256 constraintNextIndex = 2 * TRACE_WIDTH + NUM_CONSTRAINT_COMPOSITION_COLUMNS;

            for (uint256 i = 0; i < TRACE_WIDTH; i++) {
                uint256 v0 = uint256(bytes32(proof[O_OOD + i*64 : O_OOD + i*64 + 32]));
                uint256 v1 = uint256(bytes32(proof[O_OOD + i*64 + 32 : O_OOD + i*64 + 64]));
                _writeLE64(oodBytes, i * 16, v0);
                _writeLE64(oodBytes, i * 16 + 8, v1);
            }

            for (uint256 i = 0; i < NUM_CONSTRAINT_COMPOSITION_COLUMNS; i++) {
                uint256 frameIndex = constraintCurrentIndex + i;
                uint256 v0 = uint256(bytes32(proof[O_OOD + frameIndex*64 : O_OOD + frameIndex*64 + 32]));
                uint256 v1 = uint256(bytes32(proof[O_OOD + frameIndex*64 + 32 : O_OOD + frameIndex*64 + 64]));
                _writeLE64(oodBytes, (TRACE_WIDTH + i) * 16, v0);
                _writeLE64(oodBytes, (TRACE_WIDTH + i) * 16 + 8, v1);
            }

            for (uint256 i = 0; i < TRACE_WIDTH; i++) {
                uint256 v0 = uint256(bytes32(proof[O_OOD + (TRACE_WIDTH+i)*64 : O_OOD + (TRACE_WIDTH+i)*64 + 32]));
                uint256 v1 = uint256(bytes32(proof[O_OOD + (TRACE_WIDTH+i)*64 + 32 : O_OOD + (TRACE_WIDTH+i)*64 + 64]));
                _writeLE64(oodBytes, (TRACE_WIDTH + NUM_CONSTRAINT_COMPOSITION_COLUMNS + i) * 16, v0);
                _writeLE64(oodBytes, (TRACE_WIDTH + NUM_CONSTRAINT_COMPOSITION_COLUMNS + i) * 16 + 8, v1);
            }

            for (uint256 i = 0; i < NUM_CONSTRAINT_COMPOSITION_COLUMNS; i++) {
                uint256 frameIndex = constraintNextIndex + i;
                uint256 v0 = uint256(bytes32(proof[O_OOD + frameIndex*64 : O_OOD + frameIndex*64 + 32]));
                uint256 v1 = uint256(bytes32(proof[O_OOD + frameIndex*64 + 32 : O_OOD + frameIndex*64 + 64]));
                uint256 outIndex = 2 * TRACE_WIDTH + NUM_CONSTRAINT_COMPOSITION_COLUMNS + i;
                _writeLE64(oodBytes, outIndex * 16, v0);
                _writeLE64(oodBytes, outIndex * 16 + 8, v1);
            }
            bytes32 computedDigest = keccak256(oodBytes);
            bytes32 claimedDigest = bytes32(proof[O_OOD_DIGEST:O_OOD_DIGEST+32]);
            if (computedDigest != claimedDigest) revert OodDigestMismatch();
        }

        // Reseed with OOD digest
        seed = keccak256(abi.encodePacked(seed, bytes32(proof[O_OOD_DIGEST:O_OOD_DIGEST+32])));
        counter = 0;

        // Draw DEEP coefficients FROM TRANSCRIPT (20 trace + 7 constraint columns)
        uint256[2][27] memory dc;
        for (uint256 i = 0; i < NUM_DEEP_COEFFS; i++) {
            (dc[i][0], dc[i][1], counter) = _drawExt(seed, counter);
        }

        // Reseed with FRI commitment
        seed = keccak256(abi.encodePacked(seed, friRoot));
        counter = 0;
        // Draw FRI alpha (not used with 0 layers, but advances state)
        { uint256 _a; uint256 _b; (_a, _b, counter) = _drawExt(seed, counter); }

        // ═══════════════════════════════════
        //  3. Proof-of-Work
        // ═══════════════════════════════════
        {
            bytes32 ph = keccak256(abi.encodePacked(seed, _toLE(powNonce)));
            uint64 pv = _swapEndian64(uint64(bytes8(ph)));
            uint256 tz = 0;
            if (pv != 0) { uint64 t = pv; while (t & 1 == 0) { tz++; t >>= 1; } } else { tz = 64; }
            if (tz < GRINDING_BITS) revert GrindingFailed();
        }
        seed = keccak256(abi.encodePacked(seed, _toLE(powNonce)));

        // ═══════════════════════════════════
        //  4. Query Positions
        // ═══════════════════════════════════
        bool[512] memory expSet;
        uint256 expCount = 0;
        for (uint256 i = 0; i < NUM_QUERIES; i++) {
            bytes32 ph = keccak256(abi.encodePacked(seed, _toLE(uint64(i + 1))));
            uint256 pos = uint256(_swapEndian64(uint64(bytes8(ph)))) & 511;
            if (!expSet[pos]) { expSet[pos] = true; expCount++; }
        }
        uint256 numQ = uint256(bytes32(proof[O_NQ:O_NQ+32]));
        if (numQ != expCount) revert QueryCountInvalid();

        // ═══════════════════════════════════
        //  5. OOD Constraint Evaluation
        // ═══════════════════════════════════
        {
            _checkOodConstraints(proof, publicInputs, z0, z1, cc);
        }

        // ═══════════════════════════════════
        //  6. Merkle + DEEP + Remainder
        // ═══════════════════════════════════
        // z*g (for DEEP)
        (uint256 zg0, uint256 zg1) = Goldilocks.mulExtBase(z0, z1, G_TRACE);

        for (uint256 q = 0; q < numQ; q++) {
            uint256 base = O_QD + q * QSZ;
            uint256 position = uint256(bytes32(proof[base:base+32]));
            if (!expSet[position]) revert QueryPositionMismatch(q);
            expSet[position] = false; // Prevent position reuse — each position checked exactly once

            // Merkle: trace
            {
                bytes32 cur = bytes32(proof[base+32:base+64]);
                uint256 idx = position;
                for (uint256 d = 0; d < MERKLE_DEPTH; d++) {
                    bytes32 sib = bytes32(proof[base+96+d*32:base+96+(d+1)*32]);
                    cur = (idx & 1 == 0) ? keccak256(abi.encodePacked(cur, sib)) : keccak256(abi.encodePacked(sib, cur));
                    idx >>= 1;
                }
                if (cur != traceRoot) revert MerkleCheckFailed(q);
            }
            // Merkle: constraint
            {
                bytes32 cur = bytes32(proof[base+64:base+96]);
                uint256 idx = position;
                for (uint256 d = 0; d < MERKLE_DEPTH; d++) {
                    bytes32 sib = bytes32(proof[base+384+d*32:base+384+(d+1)*32]);
                    cur = (idx & 1 == 0) ? keccak256(abi.encodePacked(cur, sib)) : keccak256(abi.encodePacked(sib, cur));
                    idx >>= 1;
                }
                if (cur != constraintRoot) revert MerkleCheckFailed(q);
            }

            // Verify trace leaf hash matches raw evaluations
            // The prover provides raw trace evals; we hash them and check against the
            // Merkle-verified leaf. This prevents fake evaluations.
            {
                uint256 evOff_ = base + 672;
                bytes memory traceBytes = new bytes(TRACE_WIDTH * 8);
                for (uint256 i = 0; i < TRACE_WIDTH; i++) {
                    uint256 v = uint256(bytes32(proof[evOff_ + i*32 : evOff_ + (i+1)*32]));
                    _writeLE64(traceBytes, i * 8, v);
                }
                bytes32 computedLeaf = keccak256(traceBytes);
                bytes32 claimedLeaf = bytes32(proof[base+32:base+64]);
                require(computedLeaf == claimedLeaf, "trace eval/leaf mismatch");
            }
            // Verify constraint leaf hash matches raw evaluation
            {
                uint256 cevOff_ = base + 672 + TRACE_WIDTH * 32;
                bytes memory cBytes = new bytes(NUM_CONSTRAINT_COMPOSITION_COLUMNS * 16);
                for (uint256 i = 0; i < NUM_CONSTRAINT_COMPOSITION_COLUMNS; i++) {
                    uint256 cv0_ = uint256(bytes32(proof[cevOff_ + i*64 : cevOff_ + i*64 + 32]));
                    uint256 cv1_ = uint256(bytes32(proof[cevOff_ + i*64 + 32 : cevOff_ + i*64 + 64]));
                    _writeLE64(cBytes, i * 16, cv0_);
                    _writeLE64(cBytes, i * 16 + 8, cv1_);
                }
                bytes32 computedCLeaf = keccak256(cBytes);
                bytes32 claimedCLeaf = bytes32(proof[base+64:base+96]);
                require(computedCLeaf == claimedCLeaf, "constraint eval/leaf mismatch");
            }

            // DEEP composition + Remainder check: ALL COMPUTED IN SOLIDITY
            {
                uint256 x_q = mulmod(DOMAIN_OFFSET, Goldilocks.exp(G_LDE, position), P);
                (uint256 xmz0, uint256 xmz1) = Goldilocks.subExt(x_q, 0, z0, z1);
                (uint256 xmzg0, uint256 xmzg1) = Goldilocks.subExt(x_q, 0, zg0, zg1);

                // Read raw trace evals from proof.
                uint256 evOff = base + 672;

                // Compute DEEP numerator: sum over 20 trace cols + 7 constraint columns
                (uint256 t1n0, uint256 t1n1) = (uint256(0), uint256(0));
                (uint256 t2n0, uint256 t2n1) = (uint256(0), uint256(0));

                for (uint256 i = 0; i < TRACE_WIDTH; i++) {
                    uint256 tval = uint256(bytes32(proof[evOff + i*32 : evOff + (i+1)*32]));
                    // OOD trace values at z and z*g (from OOD frame)
                    uint256 oz0 = uint256(bytes32(proof[O_OOD + i*64 : O_OOD + i*64 + 32]));
                    uint256 oz1 = uint256(bytes32(proof[O_OOD + i*64 + 32 : O_OOD + i*64 + 64]));
                    uint256 ozg0 = uint256(bytes32(proof[O_OOD + (TRACE_WIDTH+i)*64 : O_OOD + (TRACE_WIDTH+i)*64 + 32]));
                    uint256 ozg1 = uint256(bytes32(proof[O_OOD + (TRACE_WIDTH+i)*64 + 32 : O_OOD + (TRACE_WIDTH+i)*64 + 64]));

                    // diff_z = T_i(x) - T_i(z)
                    (uint256 dz0, uint256 dz1) = Goldilocks.subExt(tval, 0, oz0, oz1);
                    // diff_zg = T_i(x) - T_i(z*g)
                    (uint256 dzg0, uint256 dzg1) = Goldilocks.subExt(tval, 0, ozg0, ozg1);

                    // t1_num += diff_z * dc[i]
                    (uint256 m0, uint256 m1) = Goldilocks.mulExt(dz0, dz1, dc[i][0], dc[i][1]);
                    (t1n0, t1n1) = Goldilocks.addExt(t1n0, t1n1, m0, m1);
                    // t2_num += diff_zg * dc[i]
                    (m0, m1) = Goldilocks.mulExt(dzg0, dzg1, dc[i][0], dc[i][1]);
                    (t2n0, t2n1) = Goldilocks.addExt(t2n0, t2n1, m0, m1);
                }

                // Constraint composition columns.
                uint256 cevOff = evOff + TRACE_WIDTH * 32;
                for (uint256 i = 0; i < NUM_CONSTRAINT_COMPOSITION_COLUMNS; i++) {
                    uint256 cv0 = uint256(bytes32(proof[cevOff + i*64 : cevOff + i*64 + 32]));
                    uint256 cv1 = uint256(bytes32(proof[cevOff + i*64 + 32 : cevOff + i*64 + 64]));
                    uint256 oczIndex = 2 * TRACE_WIDTH + i;
                    uint256 oczgIndex = 2 * TRACE_WIDTH + NUM_CONSTRAINT_COMPOSITION_COLUMNS + i;
                    uint256 ocz0 = uint256(bytes32(proof[O_OOD + oczIndex*64 : O_OOD + oczIndex*64 + 32]));
                    uint256 ocz1 = uint256(bytes32(proof[O_OOD + oczIndex*64 + 32 : O_OOD + oczIndex*64 + 64]));
                    uint256 oczg0 = uint256(bytes32(proof[O_OOD + oczgIndex*64 : O_OOD + oczgIndex*64 + 32]));
                    uint256 oczg1 = uint256(bytes32(proof[O_OOD + oczgIndex*64 + 32 : O_OOD + oczgIndex*64 + 64]));

                    (uint256 dz0, uint256 dz1) = Goldilocks.subExt(cv0, cv1, ocz0, ocz1);
                    (uint256 dzg0, uint256 dzg1) = Goldilocks.subExt(cv0, cv1, oczg0, oczg1);
                    (uint256 m0, uint256 m1) = Goldilocks.mulExt(
                        dz0,
                        dz1,
                        dc[TRACE_WIDTH + i][0],
                        dc[TRACE_WIDTH + i][1]
                    );
                    (t1n0, t1n1) = Goldilocks.addExt(t1n0, t1n1, m0, m1);
                    (m0, m1) = Goldilocks.mulExt(
                        dzg0,
                        dzg1,
                        dc[TRACE_WIDTH + i][0],
                        dc[TRACE_WIDTH + i][1]
                    );
                    (t2n0, t2n1) = Goldilocks.addExt(t2n0, t2n1, m0, m1);
                }

                // DEEP = (t1_num * (x-zg) + t2_num * (x-z)) / ((x-z)*(x-zg))
                (uint256 p1_0, uint256 p1_1) = Goldilocks.mulExt(t1n0, t1n1, xmzg0, xmzg1);
                (uint256 p2_0, uint256 p2_1) = Goldilocks.mulExt(t2n0, t2n1, xmz0, xmz1);
                (uint256 n0, uint256 n1) = Goldilocks.addExt(p1_0, p1_1, p2_0, p2_1);
                (uint256 den0, uint256 den1) = Goldilocks.mulExt(xmz0, xmz1, xmzg0, xmzg1);
                (uint256 dinv0, uint256 dinv1) = Goldilocks.invExt(den0, den1);
                (uint256 deep0, uint256 deep1) = Goldilocks.mulExt(n0, n1, dinv0, dinv1);

                // Remainder polynomial evaluation at x_q (Horner, coeffs already reversed)
                uint256 rem0 = 0; uint256 rem1 = 0;
                for (uint256 k = 0; k < FRI_REMAINDER_LEN; k++) {
                    if (k > 0) (rem0, rem1) = Goldilocks.mulExtBase(rem0, rem1, x_q);
                    uint256 coff = O_REM + k * 64;
                    (rem0, rem1) = Goldilocks.addExt(rem0, rem1,
                        uint256(bytes32(proof[coff:coff+32])),
                        uint256(bytes32(proof[coff+32:coff+64])));
                }

                // DEEP(x) must equal remainder(x)
                if (deep0 != rem0 || deep1 != rem1) revert RemainderCheckFailed(q);
            }
        }

        return true;
    }

    // ═══════════════════════════════════
    //  Helpers
    // ═══════════════════════════════════

    function _checkOodConstraints(
        bytes calldata proof,
        uint64[17] calldata publicInputs,
        uint256 z0,
        uint256 z1,
        uint256[2][30] memory cc
    ) internal pure {
        uint256[2][31] memory lgr = _lagranges(z0, z1);
        uint256[2][8] memory current;
        uint256[2][8] memory next;

        for (uint256 i = 0; i < POSEIDON_WIDTH; i++) {
            (current[i][0], current[i][1]) = _readOodExt(proof, i);
            (next[i][0], next[i][1]) = _readOodExt(proof, TRACE_WIDTH + i);
        }

        uint256[2][20] memory tEval;
        _evaluatePoseidonTransitions(current, next, lgr, tEval);

        for (uint256 i = POSEIDON_WIDTH; i < TRACE_WIDTH; i++) {
            (uint256 c0, uint256 c1) = _readOodExt(proof, i);
            (uint256 n0, uint256 n1) = _readOodExt(proof, TRACE_WIDTH + i);
            (tEval[i][0], tEval[i][1]) = Goldilocks.subExt(n0, n1, c0, c1);
        }

        (uint256 z32m1_0, uint256 z32m1_1) = _zPow32MinusOne(z0, z1);
        uint256 gLast = Goldilocks.exp(G_TRACE, TRACE_LENGTH - 1);
        (uint256 zmg_0, uint256 zmg_1) = Goldilocks.subExt(z0, z1, gLast, 0);

        (uint256 tSum0, uint256 tSum1) = (uint256(0), uint256(0));
        for (uint256 i = 0; i < NUM_TRANSITION_CONSTRAINTS; i++) {
            (uint256 m0, uint256 m1) = Goldilocks.mulExt(cc[i][0], cc[i][1], tEval[i][0], tEval[i][1]);
            (tSum0, tSum1) = Goldilocks.addExt(tSum0, tSum1, m0, m1);
        }
        (tSum0, tSum1) = Goldilocks.mulExt(tSum0, tSum1, zmg_0, zmg_1);
        {
            (uint256 inv0, uint256 inv1) = Goldilocks.invExt(z32m1_0, z32m1_1);
            (tSum0, tSum1) = Goldilocks.mulExt(tSum0, tSum1, inv0, inv1);
        }

        (uint256 bSum0, uint256 bSum1) = _evaluateBoundaryConstraints(
            proof,
            publicInputs,
            z0,
            z1,
            gLast,
            cc
        );

        (uint256 ood0, uint256 ood1) = Goldilocks.addExt(tSum0, tSum1, bSum0, bSum1);
        (uint256 claimed0, uint256 claimed1) = _combineConstraintColumnsAtZ(proof, z0, z1);
        if (ood0 != claimed0 || ood1 != claimed1) revert OodCheckFailed();
    }

    function _evaluatePoseidonTransitions(
        uint256[2][8] memory current,
        uint256[2][8] memory next,
        uint256[2][31] memory lgr,
        uint256[2][20] memory tEval
    ) internal pure {
        uint256[2][8] memory rc = _roundConstants(lgr);
        uint256[2][8] memory linearState;
        uint256[2][8] memory externalState;
        uint256[2][8] memory internalState;

        for (uint256 i = 0; i < POSEIDON_WIDTH; i++) {
            linearState[i][0] = current[i][0];
            linearState[i][1] = current[i][1];
            externalState[i][0] = current[i][0];
            externalState[i][1] = current[i][1];
            internalState[i][0] = current[i][0];
            internalState[i][1] = current[i][1];
        }

        _externalLinearLayer(linearState);

        for (uint256 i = 0; i < POSEIDON_WIDTH; i++) {
            externalState[i][0] = Goldilocks.add(externalState[i][0], rc[i][0]);
            externalState[i][1] = Goldilocks.add(externalState[i][1], rc[i][1]);
            (externalState[i][0], externalState[i][1]) =
                _exp7Ext(externalState[i][0], externalState[i][1]);
        }
        _externalLinearLayer(externalState);

        internalState[0][0] = Goldilocks.add(internalState[0][0], rc[0][0]);
        internalState[0][1] = Goldilocks.add(internalState[0][1], rc[0][1]);
        (internalState[0][0], internalState[0][1]) =
            _exp7Ext(internalState[0][0], internalState[0][1]);
        _internalLinearLayer(internalState);

        (uint256 lin0, uint256 lin1) = (lgr[0][0], lgr[0][1]);
        (uint256 ext0, uint256 ext1) = _externalSelector(lgr);
        (uint256 int0, uint256 int1) = _internalSelector(lgr);

        for (uint256 i = 0; i < POSEIDON_WIDTH; i++) {
            (uint256 e0, uint256 e1) = Goldilocks.mulExt(lin0, lin1, linearState[i][0], linearState[i][1]);
            (uint256 m0, uint256 m1) = Goldilocks.mulExt(ext0, ext1, externalState[i][0], externalState[i][1]);
            (e0, e1) = Goldilocks.addExt(e0, e1, m0, m1);
            (m0, m1) = Goldilocks.mulExt(int0, int1, internalState[i][0], internalState[i][1]);
            (e0, e1) = Goldilocks.addExt(e0, e1, m0, m1);
            (tEval[i][0], tEval[i][1]) = Goldilocks.subExt(next[i][0], next[i][1], e0, e1);
        }
    }

    function _evaluateBoundaryConstraints(
        bytes calldata proof,
        uint64[17] calldata publicInputs,
        uint256 z0,
        uint256 z1,
        uint256 gLast,
        uint256[2][30] memory cc
    ) internal pure returns (uint256 bSum0, uint256 bSum1) {
        (uint256 invFirst0, uint256 invFirst1) = Goldilocks.invExt(Goldilocks.sub(z0, 1), z1);
        (uint256 invLast0, uint256 invLast1) = Goldilocks.invExt(Goldilocks.sub(z0, gLast), z1);

        for (uint256 j = 0; j < NUM_BOUNDARY_ASSERTIONS; j++) {
            (uint256 col, uint256 expected, bool atLast) = _boundaryAssertion(j, publicInputs);
            (uint256 tv0, uint256 tv1) = _readOodExt(proof, col);
            (uint256 nm0, uint256 nm1) = Goldilocks.subExt(tv0, tv1, expected, 0);
            if (atLast) {
                (nm0, nm1) = Goldilocks.mulExt(nm0, nm1, invLast0, invLast1);
            } else {
                (nm0, nm1) = Goldilocks.mulExt(nm0, nm1, invFirst0, invFirst1);
            }
            (uint256 tm0, uint256 tm1) = Goldilocks.mulExt(
                cc[NUM_TRANSITION_CONSTRAINTS + j][0],
                cc[NUM_TRANSITION_CONSTRAINTS + j][1],
                nm0,
                nm1
            );
            (bSum0, bSum1) = Goldilocks.addExt(bSum0, bSum1, tm0, tm1);
        }
    }

    function _boundaryAssertion(uint256 index, uint64[17] calldata publicInputs)
        internal pure returns (uint256 col, uint256 expected, bool atLast)
    {
        if (index == 0) return (2, uint256(publicInputs[5]), false);
        if (index < 6) return (index + 2, 0, false);
        return (index - 6, uint256(publicInputs[index - 6]), true);
    }

    function _combineConstraintColumnsAtZ(bytes calldata proof, uint256 z0, uint256 z1)
        internal pure returns (uint256 claimed0, uint256 claimed1)
    {
        (uint256 zPow0, uint256 zPow1) = _powExt(z0, z1, TRACE_LENGTH);
        (uint256 factor0, uint256 factor1) = (uint256(1), uint256(0));
        uint256 frameStart = 2 * TRACE_WIDTH;
        for (uint256 i = 0; i < NUM_CONSTRAINT_COMPOSITION_COLUMNS; i++) {
            (uint256 c0, uint256 c1) = _readOodExt(proof, frameStart + i);
            (uint256 m0, uint256 m1) = Goldilocks.mulExt(c0, c1, factor0, factor1);
            (claimed0, claimed1) = Goldilocks.addExt(claimed0, claimed1, m0, m1);
            (factor0, factor1) = Goldilocks.mulExt(factor0, factor1, zPow0, zPow1);
        }
    }

    function _lagranges(uint256 z0, uint256 z1)
        internal pure returns (uint256[2][31] memory lgr)
    {
        (uint256 van0, uint256 van1) = _zPow32MinusOne(z0, z1);
        for (uint256 row = 0; row < 31; row++) {
            uint256 point = Goldilocks.exp(G_TRACE, row);
            (uint256 den0, uint256 den1) = Goldilocks.subExt(z0, z1, point, 0);
            (uint256 inv0, uint256 inv1) = Goldilocks.invExt(den0, den1);
            (uint256 l0, uint256 l1) = Goldilocks.mulExt(van0, van1, inv0, inv1);
            (l0, l1) = Goldilocks.mulExtBase(l0, l1, point);
            (lgr[row][0], lgr[row][1]) = Goldilocks.mulExtBase(l0, l1, INV_32);
        }
    }

    function _zPow32MinusOne(uint256 z0, uint256 z1)
        internal pure returns (uint256 r0, uint256 r1)
    {
        (r0, r1) = _powExt(z0, z1, TRACE_LENGTH);
        (r0, r1) = Goldilocks.subExt(r0, r1, 1, 0);
    }

    function _externalSelector(uint256[2][31] memory lgr)
        internal pure returns (uint256 s0, uint256 s1)
    {
        for (uint256 row = 1; row <= 4; row++) {
            (s0, s1) = Goldilocks.addExt(s0, s1, lgr[row][0], lgr[row][1]);
        }
        for (uint256 row = 27; row <= 30; row++) {
            (s0, s1) = Goldilocks.addExt(s0, s1, lgr[row][0], lgr[row][1]);
        }
    }

    function _internalSelector(uint256[2][31] memory lgr)
        internal pure returns (uint256 s0, uint256 s1)
    {
        for (uint256 row = 5; row <= 26; row++) {
            (s0, s1) = Goldilocks.addExt(s0, s1, lgr[row][0], lgr[row][1]);
        }
    }

    function _roundConstants(uint256[2][31] memory lgr)
        internal pure returns (uint256[2][8] memory rc)
    {
        for (uint256 round = 0; round < 4; round++) {
            uint256 row = 1 + round;
            for (uint256 lane = 0; lane < POSEIDON_WIDTH; lane++) {
                (uint256 m0, uint256 m1) = Goldilocks.mulExtBase(
                    lgr[row][0],
                    lgr[row][1],
                    _externalInitial(round, lane)
                );
                (rc[lane][0], rc[lane][1]) = Goldilocks.addExt(rc[lane][0], rc[lane][1], m0, m1);
            }
        }

        for (uint256 round = 0; round < 22; round++) {
            uint256 row = 5 + round;
            (uint256 m0, uint256 m1) = Goldilocks.mulExtBase(
                lgr[row][0],
                lgr[row][1],
                _internalConstant(round)
            );
            (rc[0][0], rc[0][1]) = Goldilocks.addExt(rc[0][0], rc[0][1], m0, m1);
        }

        for (uint256 round = 0; round < 4; round++) {
            uint256 row = 27 + round;
            for (uint256 lane = 0; lane < POSEIDON_WIDTH; lane++) {
                (uint256 m0, uint256 m1) = Goldilocks.mulExtBase(
                    lgr[row][0],
                    lgr[row][1],
                    _externalFinal(round, lane)
                );
                (rc[lane][0], rc[lane][1]) = Goldilocks.addExt(rc[lane][0], rc[lane][1], m0, m1);
            }
        }
    }

    function _externalLinearLayer(uint256[2][8] memory state) internal pure {
        _externalLinearChunk(state, 0);
        _externalLinearChunk(state, 4);

        uint256[2][4] memory sums;
        for (uint256 i = 0; i < 4; i++) {
            (sums[i][0], sums[i][1]) = Goldilocks.addExt(
                state[i][0],
                state[i][1],
                state[i + 4][0],
                state[i + 4][1]
            );
        }
        for (uint256 i = 0; i < POSEIDON_WIDTH; i++) {
            (state[i][0], state[i][1]) = Goldilocks.addExt(
                state[i][0],
                state[i][1],
                sums[i % 4][0],
                sums[i % 4][1]
            );
        }
    }

    function _externalLinearChunk(uint256[2][8] memory state, uint256 start) internal pure {
        uint256[2] memory x0 = state[start];
        uint256[2] memory x1 = state[start + 1];
        uint256[2] memory x2 = state[start + 2];
        uint256[2] memory x3 = state[start + 3];

        (uint256 t01_0, uint256 t01_1) = Goldilocks.addExt(x0[0], x0[1], x1[0], x1[1]);
        (uint256 t23_0, uint256 t23_1) = Goldilocks.addExt(x2[0], x2[1], x3[0], x3[1]);
        (uint256 t0123_0, uint256 t0123_1) = Goldilocks.addExt(t01_0, t01_1, t23_0, t23_1);
        (uint256 t01123_0, uint256 t01123_1) = Goldilocks.addExt(t0123_0, t0123_1, x1[0], x1[1]);
        (uint256 t01233_0, uint256 t01233_1) = Goldilocks.addExt(t0123_0, t0123_1, x3[0], x3[1]);

        (uint256 d0, uint256 d1) = Goldilocks.addExt(x0[0], x0[1], x0[0], x0[1]);
        (state[start + 3][0], state[start + 3][1]) = Goldilocks.addExt(t01233_0, t01233_1, d0, d1);
        (d0, d1) = Goldilocks.addExt(x2[0], x2[1], x2[0], x2[1]);
        (state[start + 1][0], state[start + 1][1]) = Goldilocks.addExt(t01123_0, t01123_1, d0, d1);
        (state[start][0], state[start][1]) = Goldilocks.addExt(t01123_0, t01123_1, t01_0, t01_1);
        (state[start + 2][0], state[start + 2][1]) = Goldilocks.addExt(t01233_0, t01233_1, t23_0, t23_1);
    }

    function _internalLinearLayer(uint256[2][8] memory state) internal pure {
        (uint256 sum0, uint256 sum1) = (uint256(0), uint256(0));
        for (uint256 i = 0; i < POSEIDON_WIDTH; i++) {
            (sum0, sum1) = Goldilocks.addExt(sum0, sum1, state[i][0], state[i][1]);
        }
        for (uint256 i = 0; i < POSEIDON_WIDTH; i++) {
            (uint256 d0, uint256 d1) = Goldilocks.mulExtBase(state[i][0], state[i][1], _internalDiag(i));
            (state[i][0], state[i][1]) = Goldilocks.addExt(d0, d1, sum0, sum1);
        }
    }

    function _exp7Ext(uint256 x0, uint256 x1) internal pure returns (uint256 r0, uint256 r1) {
        (uint256 x2_0, uint256 x2_1) = Goldilocks.mulExt(x0, x1, x0, x1);
        (uint256 x4_0, uint256 x4_1) = Goldilocks.mulExt(x2_0, x2_1, x2_0, x2_1);
        (r0, r1) = Goldilocks.mulExt(x4_0, x4_1, x2_0, x2_1);
        (r0, r1) = Goldilocks.mulExt(r0, r1, x0, x1);
    }

    function _powExt(uint256 x0, uint256 x1, uint256 e) internal pure returns (uint256 r0, uint256 r1) {
        r0 = 1;
        uint256 b0 = x0;
        uint256 b1 = x1;
        while (e > 0) {
            if (e & 1 == 1) {
                (r0, r1) = Goldilocks.mulExt(r0, r1, b0, b1);
            }
            e >>= 1;
            if (e > 0) {
                (b0, b1) = Goldilocks.mulExt(b0, b1, b0, b1);
            }
        }
    }

    function _readOodExt(bytes calldata proof, uint256 frameIndex)
        internal pure returns (uint256 v0, uint256 v1)
    {
        uint256 off = O_OOD + frameIndex * 64;
        v0 = uint256(bytes32(proof[off : off + 32]));
        v1 = uint256(bytes32(proof[off + 32 : off + 64]));
    }

    function _externalInitial(uint256 round, uint256 lane) internal pure returns (uint256) {
        if (round == 0) {
            if (lane == 0) return 15949291268843349465;
            if (lane == 1) return 14644164809401934923;
            if (lane == 2) return 18420360874837380316;
            if (lane == 3) return 4756469047455716334;
            if (lane == 4) return 8685499049481102115;
            if (lane == 5) return 3799221349720045367;
            if (lane == 6) return 13676397835037157930;
            return 6566439050423619635;
        }
        if (round == 1) {
            if (lane == 0) return 17428268347612331188;
            if (lane == 1) return 2833135872454503769;
            if (lane == 2) return 4767009016213040191;
            if (lane == 3) return 2797635963551733652;
            if (lane == 4) return 5312339450141126694;
            if (lane == 5) return 5356668452102813289;
            if (lane == 6) return 1234059326449530173;
            return 7724302552453704877;
        }
        if (round == 2) {
            if (lane == 0) return 14868588146468890290;
            if (lane == 1) return 12825281145595371185;
            if (lane == 2) return 13097885453579304196;
            if (lane == 3) return 7905326782341128063;
            if (lane == 4) return 14167525334039893569;
            if (lane == 5) return 2082169701994688927;
            if (lane == 6) return 12190787523818595537;
            return 12602917751946636;
        }
        if (lane == 0) return 14890907856876319003;
        if (lane == 1) return 16552240149997473409;
        if (lane == 2) return 5634093690795187558;
        if (lane == 3) return 4883714163685656967;
        if (lane == 4) return 12440776365164557866;
        if (lane == 5) return 3923800234666204307;
        if (lane == 6) return 9858064884105950259;
        return 16040043470428402038;
    }

    function _externalFinal(uint256 round, uint256 lane) internal pure returns (uint256) {
        if (round == 0) {
            if (lane == 0) return 94277733998400326;
            if (lane == 1) return 10891359798487446420;
            if (lane == 2) return 18280773820738154043;
            if (lane == 3) return 13714589910668449566;
            if (lane == 4) return 10639034072771185213;
            if (lane == 5) return 14148790895768484219;
            if (lane == 6) return 18341268649720100165;
            return 3096672942770686236;
        }
        if (round == 1) {
            if (lane == 0) return 12277596046563557393;
            if (lane == 1) return 400461754528604020;
            if (lane == 2) return 12955488253560265444;
            if (lane == 3) return 11773677676764285572;
            if (lane == 4) return 4833837465239476573;
            if (lane == 5) return 17645852643693996619;
            if (lane == 6) return 6605134696140007471;
            return 588040525114200273;
        }
        if (round == 2) {
            if (lane == 0) return 11001741536026769411;
            if (lane == 1) return 17917086578469406776;
            if (lane == 2) return 14893530806420712543;
            if (lane == 3) return 727997185253761138;
            if (lane == 4) return 3443873847340254325;
            if (lane == 5) return 13095911531247069692;
            if (lane == 6) return 8330737046680948619;
            return 6014364575875986011;
        }
        if (lane == 0) return 16851679856681761121;
        if (lane == 1) return 17817965496543149594;
        if (lane == 2) return 12823640325246269760;
        if (lane == 3) return 13685256787930775147;
        if (lane == 4) return 4682652317564502291;
        if (lane == 5) return 4233879762155685988;
        if (lane == 6) return 11097258179564187322;
        return 10804761421745472094;
    }

    function _internalConstant(uint256 round) internal pure returns (uint256) {
        uint256[22] memory c = [
            uint256(5226594323142090582),
            1243120476974621208,
            12100812801659301173,
            11228203327983058121,
            13891617888374767564,
            5742893160230537107,
            3763472116988983643,
            2466655769425769160,
            6254574254498162968,
            14183251225809189357,
            11565357354521717084,
            17300657704266685688,
            310485250821938281,
            16853586468012618118,
            1978800426240373849,
            6948188224235462572,
            1486402152218690509,
            5669161690283398991,
            17943970877073781734,
            17926851897715769433,
            13052837496695000666,
            18138113741095562305
        ];
        return c[round];
    }

    function _internalDiag(uint256 lane) internal pure returns (uint256) {
        if (lane == 0) return 18446744069414584319;
        if (lane == 1) return 1;
        if (lane == 2) return 2;
        if (lane == 3) return 9223372034707292161;
        if (lane == 4) return 3;
        if (lane == 5) return 9223372034707292160;
        if (lane == 6) return 18446744069414584318;
        return 18446744069414584317;
    }

    function _swapEndian64(uint64 v) internal pure returns (uint64) {
        v = ((v & 0xFF00FF00FF00FF00) >> 8) | ((v & 0x00FF00FF00FF00FF) << 8);
        v = ((v & 0xFFFF0000FFFF0000) >> 16) | ((v & 0x0000FFFF0000FFFF) << 16);
        return (v >> 32) | (v << 32);
    }

    function _toLE(uint64 v) internal pure returns (bytes8) {
        return bytes8(_swapEndian64(v));
    }

    /// @dev Write a uint256 value as LE u64 (8 bytes) into a bytes array at offset
    function _writeLE64(bytes memory buf, uint256 offset, uint256 val) internal pure {
        uint64 v = uint64(val);
        for (uint256 i = 0; i < 8; i++) {
            buf[offset + i] = bytes1(uint8(v & 0xFF));
            v >>= 8;
        }
    }
}
