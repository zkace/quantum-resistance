// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "./IPqValidator.sol";

/// @title PqMultisigValidator
/// @notice Stateless M-of-N Post-Quantum Threshold & Social-Recovery Validator for `ZkAceAccountV2`.
///
/// @dev Plugs directly into `ZkAceAccountV2`'s modular `IPqValidator` slot with ZERO changes to
///      `ZkAceAccountV2` or `ZkAceAccountFactoryV2`:
///      - **2-of-3 Post-Quantum Social Recovery:** e.g. daily device + air-gapped metal backup + co-custodian.
///        Lose any 1 key → recover with the other 2 keys via 48h `proposeIdentityRotation` without moving funds.
///      - **M-of-N Institutional Post-Quantum Treasury:** up to 16 independent SPHINCS- C7 signers,
///        zero elliptic curves (~106k gas per required signer).
///      - **3-Factor Defense:** pairs seamlessly with `ZkAceAccountV2`'s optional EIP-712 Hardware Guardian.
///
///      Commitment format (32 bytes, fits in `ZkAceAccountV2.idCom`):
///        `keccak256(abi.encodePacked("ZK-ACE:PQ-MULTISIG:v1", threshold, numSigners, sortedCommitments[0..N-1]))`
///      where `1 <= threshold <= numSigners <= MAX_SIGNERS (16)` and `sortedCommitments` are strictly ascending
///      (`sortedCommitments[i - 1] < sortedCommitments[i]`) and valid under `baseValidator.isValidCommitment`.
///
///      Signature (`proofData`) layout (zero-copy calldata):
///        [0]                            uint8 threshold (M)
///        [1]                            uint8 numSigners (N)
///        [2 .. 2 + 32*N)                bytes32[N] sortedSignerCommitments (strictly ascending)
///        [2 + 32*N .. 2 + 32*N + M)     uint8[M]   signerIndices (strictly ascending, < N)
///        [2 + 32*N + M .. end)          M * sigSize raw sub-signatures for `baseValidator`
///
///      Security properties:
///      - **Zero Duplicate Signers:** Strictly ascending commitments & indices prevent a single signer
///        from being counted twice.
///      - **Cross-Vault & Single-Vault Isolation:** Every sub-signature signs
///        `keccak256("ZK-ACE:PQ-MSIG-OP:v1", commitment, messageHash)` (or `ZK-ACE:PQ-MSIG-1271:v1`),
///        preventing replay between a signer's personal 1-of-1 vault and any M-of-N multisig vault.
///      - **ERC-4337 Non-Reverting & Full-Gas Estimation:** Returns `false` on any malformed input or
///        reverting base validator, and evaluates ALL `M` sub-signatures without early short-circuiting
///        so `eth_estimateUserOperationGas` measures the full `M`-signature verification gas accurately.
contract PqMultisigValidator is IPqValidator {
    uint8 public constant MAX_SIGNERS = 16;

    IPqValidator public immutable baseValidator;
    uint256 public immutable sigSize;

    error InvalidBaseValidator();
    error InvalidSigSize();
    error InvalidThreshold();
    error InvalidSignerSet();
    error InvalidSignerCommitment();

    constructor(IPqValidator baseValidator_, uint256 sigSize_) {
        if (
            address(baseValidator_) == address(0) ||
            address(baseValidator_) == address(this) ||
            address(baseValidator_).code.length == 0
        ) {
            revert InvalidBaseValidator();
        }
        if (sigSize_ == 0 || sigSize_ > 65_536) {
            revert InvalidSigSize();
        }
        baseValidator = baseValidator_;
        sigSize = sigSize_;
    }

    /// @inheritdoc IPqValidator
    function schemeName() external pure override returns (string memory) {
        return "ZK-ACE-PQ-MULTISIG-V1";
    }

    /// @inheritdoc IPqValidator
    function isValidCommitment(bytes32 commitment) external pure override returns (bool) {
        return commitment != bytes32(0);
    }

    /// @notice Compute the canonical 32-byte multisig `idCom` for a strictly ascending signer list.
    function computeMultisigCommitment(uint8 threshold, bytes32[] calldata sortedCommitments)
        external
        view
        returns (bytes32)
    {
        uint256 n = sortedCommitments.length;
        if (n == 0 || n > MAX_SIGNERS) revert InvalidSignerSet();
        if (threshold == 0 || threshold > n) revert InvalidThreshold();

        bytes32 prev;
        for (uint256 i = 0; i < n;) {
            bytes32 com = sortedCommitments[i];
            if (i > 0 && com <= prev) revert InvalidSignerSet();
            if (!baseValidator.isValidCommitment(com)) revert InvalidSignerCommitment();
            prev = com;
            unchecked {
                ++i;
            }
        }

        return keccak256(abi.encodePacked("ZK-ACE:PQ-MULTISIG:v1", threshold, uint8(n), sortedCommitments));
    }

    /// @notice Domain-separated UserOp message signed by each participating PQ signer.
    function multisigUserOpMessage(bytes32 commitment, bytes32 messageHash) public pure returns (bytes32) {
        return keccak256(abi.encodePacked("ZK-ACE:PQ-MSIG-OP:v1", commitment, messageHash));
    }

    /// @notice Domain-separated EIP-1271 digest signed by each participating PQ signer.
    function multisigEip1271Message(bytes32 commitment, bytes32 digest) public pure returns (bytes32) {
        return keccak256(abi.encodePacked("ZK-ACE:PQ-MSIG-1271:v1", commitment, digest));
    }

    /// @inheritdoc IPqValidator
    function verify(
        bytes32 commitment,
        bytes32 messageHash,
        uint256 zkNonce,
        uint256 chainId,
        bytes calldata proofData
    ) external view override returns (bool) {
        (bool headerOk, uint8 threshold, uint256 indicesOffset, uint256 sigsOffset) =
            _validateHeader(commitment, proofData);
        if (!headerOk) return false;

        bytes32 msMsg = multisigUserOpMessage(commitment, messageHash);
        uint256 sz = sigSize;
        bool allValid = true;

        // Evaluate every participating signer without short-circuiting so ERC-4337
        // `eth_estimateUserOperationGas` measures the full M-of-N verification gas.
        for (uint256 j = 0; j < threshold;) {
            uint256 idx = uint8(proofData[indicesOffset + j]);
            bytes32 signerCom = _readBytes32(proofData, 2 + idx * 32);
            uint256 sigStart = sigsOffset + j * sz;
            bytes calldata sigSlice = proofData[sigStart:sigStart + sz];

            bool ok = false;
            try baseValidator.verify(signerCom, msMsg, zkNonce, chainId, sigSlice) returns (bool v) {
                ok = v;
            } catch {
                ok = false;
            }
            allValid = allValid && ok;
            unchecked {
                ++j;
            }
        }

        return allValid;
    }

    /// @inheritdoc IPqValidator
    function verifyEip1271(
        bytes32 commitment,
        address account,
        bytes32 digest,
        uint256 chainId,
        bytes calldata proofData
    ) external view override returns (bool) {
        (bool headerOk, uint8 threshold, uint256 indicesOffset, uint256 sigsOffset) =
            _validateHeader(commitment, proofData);
        if (!headerOk) return false;

        bytes32 msDigest = multisigEip1271Message(commitment, digest);
        uint256 sz = sigSize;

        for (uint256 j = 0; j < threshold;) {
            uint256 idx = uint8(proofData[indicesOffset + j]);
            bytes32 signerCom = _readBytes32(proofData, 2 + idx * 32);
            uint256 sigStart = sigsOffset + j * sz;
            bytes calldata sigSlice = proofData[sigStart:sigStart + sz];

            bool ok = false;
            try baseValidator.verifyEip1271(signerCom, account, msDigest, chainId, sigSlice) returns (bool v) {
                ok = v;
            } catch {
                ok = false;
            }
            if (!ok) return false;
            unchecked {
                ++j;
            }
        }

        return true;
    }

    function _validateHeader(bytes32 commitment, bytes calldata proofData)
        internal
        view
        returns (bool ok, uint8 threshold, uint256 indicesOffset, uint256 sigsOffset)
    {
        if (commitment == bytes32(0) || proofData.length < 2) {
            return (false, 0, 0, 0);
        }

        threshold = uint8(proofData[0]);
        uint8 numSigners = uint8(proofData[1]);
        if (threshold == 0 || numSigners == 0 || numSigners > MAX_SIGNERS || threshold > numSigners) {
            return (false, 0, 0, 0);
        }

        indicesOffset = 2 + uint256(numSigners) * 32;
        sigsOffset = indicesOffset + uint256(threshold);
        uint256 expectedLen = sigsOffset + uint256(threshold) * sigSize;
        if (proofData.length != expectedLen) {
            return (false, 0, 0, 0);
        }

        // Verify strictly ascending, canonical signer commitments
        bytes32 prevCom;
        for (uint256 i = 0; i < numSigners;) {
            bytes32 com = _readBytes32(proofData, 2 + i * 32);
            if (i > 0 && com <= prevCom) return (false, 0, 0, 0);
            try baseValidator.isValidCommitment(com) returns (bool comOk) {
                if (!comOk) return (false, 0, 0, 0);
            } catch {
                return (false, 0, 0, 0);
            }
            prevCom = com;
            unchecked {
                ++i;
            }
        }

        // Verify exact multisig commitment digest
        bytes32 computed =
            keccak256(abi.encodePacked("ZK-ACE:PQ-MULTISIG:v1", threshold, numSigners, proofData[2:indicesOffset]));
        if (computed != commitment) {
            return (false, 0, 0, 0);
        }

        // Verify strictly ascending in-bounds signer indices (guarantees M distinct signers)
        uint8 prevIdx;
        for (uint256 j = 0; j < threshold;) {
            uint8 idx = uint8(proofData[indicesOffset + j]);
            if (idx >= numSigners) return (false, 0, 0, 0);
            if (j > 0 && idx <= prevIdx) return (false, 0, 0, 0);
            prevIdx = idx;
            unchecked {
                ++j;
            }
        }

        return (true, threshold, indicesOffset, sigsOffset);
    }

    function _readBytes32(bytes calldata data, uint256 offset) internal pure returns (bytes32 word) {
        assembly {
            word := calldataload(add(data.offset, offset))
        }
    }
}
