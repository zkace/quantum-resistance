// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "account-abstraction/core/BaseAccount.sol";
import "account-abstraction/interfaces/IEntryPoint.sol";
import "./IStarkVerifier.sol";

/// @title StarkZkAceAccount (DEPRECATED / UNSAFE v1 — DO NOT DEPLOY)
/// @notice SECURITY WARNING: Legacy v1 account tied to the broken v1 StarkVerifier, immutable verifier,
///         and reverting _validateSignature (AA23 instead of SIG_VALIDATION_FAILED).
///         Use ZkAceAccountV2 with SphincsC7Validator or StarkVerifierV2 instead.
/// @dev Retained only for historical test reproducibility.
contract StarkZkAceAccount is BaseAccount {
    IEntryPoint private immutable _entryPoint;
    IStarkVerifier public immutable verifier;

    /// @notice Domain tag set at deployment (block.chainid).
    uint256 public immutable domainTag;

    /// @notice The identity commitment anchoring this account (paper: ID_com).
    ///         Stored as bytes32: 4 packed Goldilocks elements (4 × 8 bytes = 32 bytes).
    ///         Provides 256-bit classical / 128-bit post-quantum security.
    ///         Mutable to support identity rotation.
    bytes32 public idCom;

    /// @notice ZK-ACE replay-prevention nonce (monotonically increasing).
    uint256 public zkNonce;

    /// @notice Emergency pause flag.
    bool public paused;

    // --- Identity Rotation (2-step timelock) ---
    bytes32 public pendingIdCom;
    uint256 public rotationUnlocksAt;
    uint256 public constant ROTATION_DELAY = 2 days;

    /// @dev Goldilocks prime: p = 2^64 - 2^32 + 1
    uint256 private constant _GOLDILOCKS_P = 18446744069414584321;

    // ========== Errors ==========

    error InvalidProof();
    error UserOpHashMismatch(uint256 index, uint64 expected, uint64 provided);
    error IdComMismatch(bytes32 expected, bytes32 provided);
    error NonceMismatch(uint256 expected, uint64 provided);
    error DomainMismatch(uint64 expected, uint64 provided);
    error ReservedInputNonZero(uint256 index, uint64 provided);
    error AccountPaused();
    error NoRotationPending();
    error RotationTimelockActive(uint256 unlocksAt);

    // ========== Events ==========

    event IdentityRotationProposed(bytes32 indexed oldIdCom, bytes32 indexed newIdCom, uint256 unlocksAt);
    event IdentityRotated(bytes32 indexed oldIdCom, bytes32 indexed newIdCom);
    event Paused(bool isPaused);

    // ========== Constructor ==========

    constructor(
        IEntryPoint entryPoint_,
        IStarkVerifier verifier_,
        bytes32 idCom_
    ) {
        _entryPoint = entryPoint_;
        verifier = verifier_;
        idCom = idCom_;
        domainTag = block.chainid;
    }

    function entryPoint() public view override returns (IEntryPoint) {
        return _entryPoint;
    }

    // ========== Signature Validation ==========

    /// @notice Validate a ZK-ACE STARK authorization proof.
    /// @dev The signature field of the UserOp contains:
    ///      - bytes proof:          The serialized STARK proof
    ///      - uint64[17] pubInputs: 17 Goldilocks elements
    ///        [0..3]   id_com      — identity commitment (4 elements)
    ///        [4]      zkNonce     — account-local replay-prevention nonce
    ///        [5]      domain      — chain/application domain
    ///        [6..9]   userOpHash  — ERC-4337 userOpHash split into 4 elements
    ///        [10..16] reserved    — must be zero
    ///      Encoded as: abi.encode(bytes proof, uint64[17] pubInputs)
    ///      This account checks all context public inputs directly before accepting
    ///      the verifier result. The STARK proves knowledge of REV for id_com; the
    ///      contract binds that proof to this exact UserOperation and nonce.
    function _validateSignature(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash
    ) internal override returns (uint256 validationData) {
        // CRITICAL-1 fix: Don't block validation when paused — only block execute().
        // This allows the owner to submit an unpause transaction even while paused.
        // The pause blocks execution of user transactions, not signature validation.
        // Paused state is checked in _requireForExecute() which gates execute().

        // Decode the STARK proof and public inputs from the signature field.
        (
            bytes memory proof,
            uint64[17] memory pubInputs
        ) = abi.decode(userOp.signature, (bytes, uint64[17]));

        // --- Step 6: Context binding -- bind to the ERC-4337 userOpHash ---
        // Split userOpHash into 4 Goldilocks elements (each 64-bit limb reduced mod P).
        {
            uint256 hval = uint256(userOpHash);
            uint64 uh0 = uint64((hval >> 192) % _GOLDILOCKS_P);
            uint64 uh1 = uint64(((hval >> 128) & 0xFFFFFFFFFFFFFFFF) % _GOLDILOCKS_P);
            uint64 uh2 = uint64(((hval >> 64) & 0xFFFFFFFFFFFFFFFF) % _GOLDILOCKS_P);
            uint64 uh3 = uint64((hval & 0xFFFFFFFFFFFFFFFF) % _GOLDILOCKS_P);
            if (pubInputs[6] != uh0) revert UserOpHashMismatch(0, uh0, pubInputs[6]);
            if (pubInputs[7] != uh1) revert UserOpHashMismatch(1, uh1, pubInputs[7]);
            if (pubInputs[8] != uh2) revert UserOpHashMismatch(2, uh2, pubInputs[8]);
            if (pubInputs[9] != uh3) revert UserOpHashMismatch(3, uh3, pubInputs[9]);
        }

        // --- Step 7a: Verify identity commitment matches this account ---
        // idCom on-chain = packed 4 Goldilocks elements (4 × 8 bytes = 32 bytes)
        bytes32 proofIdCom = bytes32(
            (uint256(pubInputs[0]) << 192) |
            (uint256(pubInputs[1]) << 128) |
            (uint256(pubInputs[2]) << 64) |
            uint256(pubInputs[3])
        );
        if (proofIdCom != idCom) {
            revert IdComMismatch(idCom, proofIdCom);
        }

        // --- Step 7b: Verify nonce matches the account-local replay nonce ---
        if (pubInputs[4] != zkNonce) {
            revert NonceMismatch(zkNonce, pubInputs[4]);
        }

        // --- Step 7c: Verify domain matches block.chainid ---
        // MED-2 fix: Require chain ID fits in Goldilocks field to prevent collisions
        require(domainTag < _GOLDILOCKS_P, "chain ID exceeds Goldilocks field");
        uint64 expectedDomain = uint64(domainTag);
        if (pubInputs[5] != expectedDomain) {
            revert DomainMismatch(expectedDomain, pubInputs[5]);
        }

        // --- Step 7d: Reserved inputs must stay zero for forward compatibility ---
        for (uint256 i = 10; i < 17; i++) {
            if (pubInputs[i] != 0) {
                revert ReservedInputNonZero(i, pubInputs[i]);
            }
        }

        // --- Step 8: Verify the STARK proof ---
        // Convert memory bytes to calldata-compatible call
        bool valid = _callVerifier(proof, pubInputs);
        if (!valid) {
            revert InvalidProof();
        }

        // --- Step 9: Advance the account-local zkNonce after a verified proof ---
        zkNonce++;

        // --- Step 10: Accept ---
        return 0; // SIG_VALIDATION_SUCCESS
    }

    /// @dev Call the verifier contract. We need this wrapper because the proof
    ///      comes from abi.decode (memory) but IStarkVerifier expects calldata.
    ///      We use a low-level staticcall with the proper encoding.
    function _callVerifier(
        bytes memory proof,
        uint64[17] memory pubInputs
    ) internal view returns (bool) {
        // Encode the call to verifyProof(bytes,uint64[17])
        bytes memory callData = abi.encodeWithSelector(
            IStarkVerifier.verifyProof.selector,
            proof,
            pubInputs
        );

        (bool success, bytes memory returnData) = address(verifier).staticcall(callData);
        if (!success || returnData.length < 32) {
            return false;
        }

        return abi.decode(returnData, (bool));
    }

    // ========== Identity Rotation (2-step timelock) ==========

    /// @notice Propose a new identity commitment. Must be called via a valid
    ///         ZK-ACE proof through the EntryPoint.
    function proposeIdentityRotation(bytes32 newIdCom) external {
        _requireForExecute();
        pendingIdCom = newIdCom;
        rotationUnlocksAt = block.timestamp + ROTATION_DELAY;
        emit IdentityRotationProposed(idCom, newIdCom, rotationUnlocksAt);
    }

    /// @notice Confirm a pending identity rotation after the timelock expires.
    function confirmIdentityRotation() external {
        _requireForExecute();
        if (pendingIdCom == bytes32(0)) revert NoRotationPending();
        if (block.timestamp < rotationUnlocksAt) revert RotationTimelockActive(rotationUnlocksAt);

        bytes32 oldIdCom = idCom;
        idCom = pendingIdCom;
        // Do NOT reset zkNonce. It is monotonically increasing across identity
        // rotations, and the account checks both the stored idCom and current
        // zkNonce before accepting a proof.
        pendingIdCom = bytes32(0);
        rotationUnlocksAt = 0;
        emit IdentityRotated(oldIdCom, idCom);
    }

    /// @notice Cancel a pending identity rotation.
    function cancelIdentityRotation() external {
        _requireForExecute();
        pendingIdCom = bytes32(0);
        rotationUnlocksAt = 0;
    }

    // ========== Emergency Pause ==========

    /// @dev Override to enforce pause on execute/executeBatch, but NOT on setPaused.
    function _requireForExecute() internal view override {
        _requireFromEntryPoint();
        // When paused, only setPaused(false) is allowed via direct call below.
        // All other executions (transfers, contract calls) are blocked.
        if (paused) revert AccountPaused();
    }

    /// @notice Toggle emergency pause. Bypasses the pause check so the account
    ///         can be unpaused even when paused. Still requires a valid ZK proof
    ///         through the EntryPoint (i.e., only the identity holder can unpause).
    function setPaused(bool _paused) external {
        _requireFromEntryPoint(); // requires valid proof, but NOT blocked by pause
        paused = _paused;
        emit Paused(_paused);
    }

    /// @notice Allow receiving ETH.
    receive() external payable {}
}
