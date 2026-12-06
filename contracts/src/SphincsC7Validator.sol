// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "./IPqValidator.sol";
import "./IERC7913SignatureVerifier.sol";

/// @title SphincsC7Validator
/// @notice Default ZK-ACE v2 post-quantum validator using stateless Keccak-256 SPHINCS- C7
///         (WOTS+C / FORS+C: h=24, d=2, a=16, k=8, w=8, l=43, target_sum=151, sig=3,704 B).
///         Implements both `IPqValidator` (ZK-ACE v2) and finalized Ethereum `IERC7913SignatureVerifier`
///         (`0x024ad318`) so any ERC-7913 smart account (OpenZeppelin 5.x, Safe, multisigs) can use it directly.
///
/// @dev Adapted from Nicolas Consigny's MIT-licensed SPHINCs- C7Asm verifier
///      (FIPS 205 §4.2 uncompressed 32-byte ADRS with native EVM keccak256).
///
///      - Security: 128-bit post-quantum (pure Keccak-256; zero elliptic curves, zero lattices).
///      - Commitment / ERC-7913 Key layout: bytes32(pkSeed[0..16] || pkRoot[0..16]) — fits in 1 storage slot.
///      - On-chain verify gas: ~96,000 gas (vs ~10.46M gas for the obsolete v1 STARK verifier).
///      - Returns `false` / `0xffffffff` (never reverts) on malformed signatures for ERC-4337/ERC-7913 compatibility.
contract SphincsC7Validator is IPqValidator, IERC7913SignatureVerifier {
    uint256 public constant SIG_SIZE = 3704;
    bytes4 public constant ERC7913_MAGIC = IERC7913SignatureVerifier.verify.selector; // 0x024ad318
    bytes4 public constant ERC7913_INVALID = 0xffffffff;
    bytes32 private constant N_MASK = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000000000000000000000000000;

    // Pairwise-disjoint 32-byte H_msg domain words (mstore(0x80, hmsgDomain)):
    // Eliminates cross-protocol signature confusion between raw/ERC-7913, UserOp, and EIP-1271.
    bytes32 public constant HMSG_DOMAIN_RAW =
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF;
    bytes32 public constant HMSG_DOMAIN_USEROP =
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF01;
    bytes32 public constant HMSG_DOMAIN_EIP1271 =
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF02;

    /// @inheritdoc IPqValidator
    function schemeName() external pure override returns (string memory) {
        return "SPHINCS-C7-KECCAK256";
    }

    /// @inheritdoc IPqValidator
    function isValidCommitment(bytes32 commitment) public pure override returns (bool) {
        bytes32 pkSeed = commitment & N_MASK;
        bytes32 pkRoot = bytes32(uint256(commitment) << 128);
        return pkSeed != bytes32(0) && pkRoot != bytes32(0);
    }

    /// @inheritdoc IPqValidator
    function verify(
        bytes32 commitment,
        bytes32 messageHash,
        uint256 zkNonce,
        uint256 chainId,
        bytes calldata proofData
    ) external pure override returns (bool) {
        if (proofData.length != SIG_SIZE || !isValidCommitment(commitment)) {
            return false;
        }
        bytes32 pkSeed = commitment & N_MASK;
        bytes32 pkRoot = bytes32(uint256(commitment) << 128);
        bytes32 domainMsg = keccak256(
            abi.encodePacked("ZK-ACE:SPHINCS-C7:v2", chainId, zkNonce, messageHash)
        );
        _verifyRawAndReturn(
            pkSeed,
            pkRoot,
            domainMsg,
            proofData,
            HMSG_DOMAIN_USEROP,
            bytes32(uint256(1)),
            bytes32(0)
        );
    }

    /// @inheritdoc IPqValidator
    function verifyEip1271(
        bytes32 commitment,
        address account,
        bytes32 digest,
        uint256 chainId,
        bytes calldata proofData
    ) external pure override returns (bool) {
        if (proofData.length != SIG_SIZE || !isValidCommitment(commitment)) {
            return false;
        }
        bytes32 pkSeed = commitment & N_MASK;
        bytes32 pkRoot = bytes32(uint256(commitment) << 128);
        bytes32 domainMsg = keccak256(
            abi.encodePacked("ZK-ACE:EIP1271:SPHINCS-C7:v2", chainId, account, digest)
        );
        _verifyRawAndReturn(
            pkSeed,
            pkRoot,
            domainMsg,
            proofData,
            HMSG_DOMAIN_EIP1271,
            bytes32(uint256(1)),
            bytes32(0)
        );
    }

    /// @inheritdoc IERC7913SignatureVerifier
    /// @dev `key` is the 32-byte packed SPHINCS- C7 public key (`pkSeed[0..16] || pkRoot[0..16]`).
    ///      Uses `HMSG_DOMAIN_RAW` (0xFF..FF), which is cryptographically disjoint at the H_msg root
    ///      from ZK-ACE UserOp (`...01`) and EIP-1271 (`...02`) domains, preventing cross-protocol oracle replay.
    function verify(
        bytes calldata key,
        bytes32 hash,
        bytes calldata signature
    ) external pure override returns (bytes4) {
        if (key.length != 32 || signature.length != SIG_SIZE) {
            return ERC7913_INVALID;
        }
        bytes32 commitment = bytes32(key);
        if (!isValidCommitment(commitment)) {
            return ERC7913_INVALID;
        }
        bytes32 pkSeed = commitment & N_MASK;
        bytes32 pkRoot = bytes32(uint256(commitment) << 128);
        _verifyRawAndReturn(
            pkSeed,
            pkRoot,
            hash,
            signature,
            HMSG_DOMAIN_RAW,
            bytes32(ERC7913_MAGIC),
            bytes32(ERC7913_INVALID)
        );
    }

    /// @notice Direct low-level verification for benchmarking and raw-digest tests (`HMSG_DOMAIN_RAW`).
    function verifyRaw(
        bytes32 pkSeed,
        bytes32 pkRoot,
        bytes32 message,
        bytes calldata sig
    ) external pure returns (bool) {
        if (
            sig.length != SIG_SIZE ||
            pkSeed == bytes32(0) ||
            pkRoot == bytes32(0) ||
            (pkSeed & N_MASK) != pkSeed ||
            (pkRoot & N_MASK) != pkRoot
        ) {
            return false;
        }
        _verifyRawAndReturn(
            pkSeed,
            pkRoot,
            message,
            sig,
            HMSG_DOMAIN_RAW,
            bytes32(uint256(1)),
            bytes32(0)
        );
    }

    /// @dev Terminal Yul assembly verifier (never returns to Solidity; every exit executes
    ///      an unconditional `return(0x00, 0x20)`). Uses scratch slots 0x00..0x5E0 directly.
    function _verifyRawAndReturn(
        bytes32 pkSeed,
        bytes32 pkRoot,
        bytes32 message,
        bytes calldata sig,
        bytes32 hmsgDomain,
        bytes32 successWord,
        bytes32 failWord
    ) internal pure {
        assembly {
            let mask := 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000000000000000000000000000
            let seed := pkSeed
            let root := pkRoot
            mstore(0x00, seed)

            // H_msg (domain-separated, 160 bytes)
            let R := and(calldataload(sig.offset), mask)
            mstore(0x20, root)
            mstore(0x40, R)
            mstore(0x60, message)
            mstore(0x80, hmsgDomain)
            let digest := keccak256(0x00, 0xA0)

            let htIdx := and(shr(128, digest), 0xFFFFFF)

            // FORS+C (K=8, A=16): forced-zero check on last tree index (bits 112..127)
            let dVal := digest
            if and(shr(112, dVal), 0xFFFF) {
                mstore(0x00, failWord)
                return(0x00, 0x20)
            }

            let sigBase := sig.offset
            let idxLeaf0 := and(htIdx, 0xFFF)
            let idxTree0 := shr(12, htIdx)
            let forsBase := or(shl(128, idxTree0), or(shl(96, 3), shl(64, idxLeaf0)))

            // K-1 = 7 normal FORS trees
            let authPtr := add(sigBase, 144)
            for { let i := 0 } lt(i, 7) { i := add(i, 1) } {
                let tIdx := or(shl(16, i), and(dVal, 0xFFFF))
                dVal := shr(16, dVal)
                let secretVal := and(calldataload(add(sigBase, add(16, shl(4, i)))), mask)

                mstore(0x20, or(forsBase, tIdx))
                mstore(0x40, secretVal)
                let node := and(keccak256(0x00, 0x60), mask)

                let heightAdrs := forsBase
                let authEnd := add(authPtr, 256)
                for { } lt(authPtr, authEnd) { authPtr := add(authPtr, 16) } {
                    let s := shl(5, and(tIdx, 1))
                    tIdx := shr(1, tIdx)
                    heightAdrs := add(heightAdrs, 0x100000000)
                    mstore(0x20, or(heightAdrs, tIdx))
                    mstore(xor(0x40, s), node)
                    mstore(xor(0x60, s), and(calldataload(authPtr), mask))
                    node := and(keccak256(0x00, 0x80), mask)
                }
                mstore(add(0x80, shl(5, i)), node)
            }

            // Last tree (i = 7, forced-zero index 0)
            {
                let lastSecret := and(calldataload(add(sigBase, 128)), mask)
                mstore(0x20, or(forsBase, shl(16, 7)))
                mstore(0x40, lastSecret)
                mstore(0x160, and(keccak256(0x00, 0x60), mask))
            }

            // Compress 8 FORS roots in place from 0x40..0x180 (320 bytes = 0x140)
            mstore(0x40, seed)
            mstore(0x60, or(shl(128, idxTree0), or(shl(96, 4), shl(64, idxLeaf0))))
            let forsPk := and(keccak256(0x40, 0x140), mask)

            // Hypertree (D=2, SUBTREE_H=12, W=8, L=43, TARGET_SUM=151)
            let currentNode := forsPk
            let idxTree := htIdx
            let sigPtr := add(sigBase, 1936)

            for { let layer := 0 } lt(layer, 2) { layer := add(layer, 1) } {
                let idxLeaf := and(idxTree, 0xFFF)
                idxTree := shr(12, idxTree)

                let wotsAdrs := or(shl(224, layer), or(shl(128, idxTree), shl(64, idxLeaf)))
                let countPtr := add(sigPtr, 688)
                let count := shr(224, calldataload(countPtr))

                mstore(0x20, wotsAdrs)
                mstore(0x40, currentNode)
                mstore(0x60, count)
                let d := keccak256(0x00, 0x80)

                // Branch-free SWAR sum of 43 3-bit base-8 digits == 151
                let digitSum := and(d, 0x1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF)
                digitSum := add(
                    and(digitSum, 0x1C71C71C71C71C71C71C71C71C71C71C7),
                    and(shr(3, digitSum), 0x1C71C71C71C71C71C71C71C71C71C71C7)
                )
                digitSum := add(
                    and(digitSum, 0x3F03F03F03F03F03F03F03F03F03F03F),
                    and(shr(6, digitSum), 0x3F03F03F03F03F03F03F03F03F03F03F)
                )
                digitSum := and(shr(120, mul(digitSum, 0x1001001001001001001001001001001)), 0xFFF)
                if iszero(eq(digitSum, 151)) {
                    mstore(0x00, failWord)
                    return(0x00, 0x20)
                }

                // 43 WOTS+C chains
                let outPtr := 0x80
                for { } lt(sigPtr, countPtr) { sigPtr := add(sigPtr, 16) } {
                    mstore(0x40, and(calldataload(sigPtr), mask))
                    let adrsEnd := or(wotsAdrs, 7)
                    for { let adrs := or(wotsAdrs, and(d, 0x7)) } lt(adrs, adrsEnd) { adrs := add(adrs, 1) } {
                        mstore(0x20, adrs)
                        mstore(0x40, and(keccak256(0x00, 0x60), mask))
                    }
                    mstore(outPtr, mload(0x40))
                    outPtr := add(outPtr, 0x20)
                    d := shr(3, d)
                    wotsAdrs := add(wotsAdrs, 0x100000000)
                }

                // Compress 43 WOTS endpoints in place from 0x40..0x5E0 (1440 bytes = 0x5A0)
                let pkAdrs := or(shl(224, layer), or(shl(128, idxTree), or(shl(96, 1), shl(64, idxLeaf))))
                mstore(0x40, seed)
                mstore(0x60, pkAdrs)
                let merkleNode := and(keccak256(0x40, 0x5A0), mask)

                // Merkle auth path (12 levels)
                let treeAdrs := or(shl(224, layer), or(shl(128, idxTree), shl(96, 2)))
                let mIdx := idxLeaf
                let merklePtr := add(countPtr, 4)
                sigPtr := add(merklePtr, 192)
                for { } lt(merklePtr, sigPtr) { merklePtr := add(merklePtr, 16) } {
                    let s := shl(5, and(mIdx, 1))
                    mIdx := shr(1, mIdx)
                    treeAdrs := add(treeAdrs, 0x100000000)
                    mstore(0x20, or(treeAdrs, mIdx))
                    mstore(xor(0x40, s), merkleNode)
                    mstore(xor(0x60, s), and(calldataload(merklePtr), mask))
                    merkleNode := and(keccak256(0x00, 0x80), mask)
                }

                currentNode := merkleNode
            }

            switch eq(currentNode, root)
            case 1 { mstore(0x00, successWord) }
            default { mstore(0x00, failWord) }
            return(0x00, 0x20)
        }
    }
}
