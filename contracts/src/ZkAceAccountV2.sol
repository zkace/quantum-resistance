// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "account-abstraction/core/BaseAccount.sol";
import "account-abstraction/interfaces/IEntryPoint.sol";
import "@openzeppelin/contracts/interfaces/IERC1271.sol";
import "@openzeppelin/contracts/token/ERC721/IERC721Receiver.sol";
import "@openzeppelin/contracts/token/ERC721/utils/ERC721Holder.sol";
import "@openzeppelin/contracts/token/ERC1155/utils/ERC1155Holder.sol";
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import "./IPqValidator.sol";

/// @title ZkAceAccountV2
/// @notice Modular Post-Quantum ERC-4337 v0.7 Smart Account with Optional 2-of-2 Hybrid Hardware Guardian.
///
/// @dev Architecture & Security Properties:
///      1. Modular `IPqValidator`: defaults to ~96k–104k-gas pure-Keccak SPHINCS- C7 (ERC-7913),
///         supports True-ZK STARK v2, and upgrades via 48h timelock to future Ethereum PQ precompiles
///         (EIP-8051 / EIP-8052 / EIP-8141) with zero address change or fund migration.
///      2. Optional 2-of-2 Hybrid Guardian (`guardian != address(0)`): requires BOTH a valid post-quantum
///         signature from `validator` AND a non-malleable classical ECDSA signature from `guardian`
///         (e.g., Ledger / MetaMask hardware wallet), encoded as `pqSig || ecSig (65 bytes)`.
///         - Protects against Shor breaking ECDSA (attacker still needs PQ sig).
///         - Protects against browser compromise or PQ verifier bugs (attacker still needs hardware wallet).
///         - Can be enabled, rotated, or cleanly sunset back to Pure PQ (`address(0)`) via 48h timelock.
///      3. ERC-4337 compliant validation: never reverts on invalid/malformed signatures (returns
///         `SIG_VALIDATION_FAILED (1)`) and always evaluates `validator.verify` before returning
///         so `eth_estimateUserOperationGas` measures full verification gas accurately.
///      4. Zero-copy calldata forwarding for both `pqSig` and `ecSig`.
///      5. Emergency pause blocks fund transfers and timelock confirmations while still allowing
///         `setPaused`, `cancelIdentityRotation`, `cancelValidatorUpgrade`, and `cancelGuardianUpdate`.
contract ZkAceAccountV2 is BaseAccount, IERC1271, ERC721Holder, ERC1155Holder {
    IEntryPoint private immutable _entryPoint;

    // --- Slot 0 (30 / 32 bytes packed — read in a single SLOAD during validation & EIP-1271) ---
    /// @notice Active post-quantum validator module (upgradeable via 48h timelock).
    IPqValidator public validator;

    /// @notice Emergency pause flag.
    bool public paused;

    /// @notice True while a 48h guardian update (including Quantum Sunset to address(0)) is queued.
    bool public guardianUpdatePending;

    /// @notice Monotonic authorization epoch incremented on rotation/upgrade/guardian confirmation
    ///         or explicit `invalidateSignatures()`. Kills post-Quantum-Sunset replay of any
    ///         pre-harvested PQ EIP-1271 or future-nonce UserOp signatures.
    uint64 public authEpoch;

    /// @notice Active 32-byte post-quantum identity commitment.
    bytes32 public idCom;

    /// @notice Optional classical hardware ECDSA cosigner (`address(0)` = Pure Post-Quantum mode).
    address public guardian;

    /// @notice Monotonically increasing replay-prevention nonce (never resets on rotation/upgrade).
    uint256 public zkNonce;

    // --- Identity Rotation (48h 2-step timelock) ---
    bytes32 public pendingIdCom;
    uint256 public rotationUnlocksAt;

    // --- Validator Upgrade (48h 2-step timelock) ---
    IPqValidator public pendingValidator;
    bytes32 public pendingValidatorIdCom;
    uint256 public validatorUpgradeUnlocksAt;

    // --- 2-of-2 Hybrid Guardian Update (48h 2-step timelock) ---
    address public pendingGuardian;
    uint256 public guardianUpdateUnlocksAt;

    uint256 public constant TIMELOCK_DELAY = 2 days;
    bytes4 private constant _EIP1271_MAGIC_VALUE = 0x1626ba7e;
    uint256 private constant _SIG_VALIDATION_FAILED = 1;
    uint256 private constant _ECDSA_SIG_LEN = 65;

    // --- EIP-712 Structured Typed Data Constants (2-of-2 Hardware Guardian Cosigning) ---
    bytes32 private constant _EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant _EIP712_NAME_HASH = keccak256("ZK-ACE Vault");
    bytes32 private constant _EIP712_VERSION_HASH = keccak256("2");
    bytes32 public constant HYBRID_USEROP_TYPEHASH =
        keccak256("HybridUserOp(bytes32 userOpHash,uint256 zkNonce,uint64 authEpoch)");
    bytes32 public constant HYBRID_EIP1271_TYPEHASH =
        keccak256("HybridEip1271(bytes32 hash,uint64 authEpoch)");

    // ========== Errors ==========

    error InvalidEntryPoint();
    error InvalidValidator();
    error InvalidCommitment();
    error InvalidGuardian();
    error SameCommitment();
    error SameGuardian();
    error AccountPaused();
    error NoRotationPending();
    error RotationTimelockActive(uint256 unlocksAt);
    error NoValidatorUpgradePending();
    error ValidatorUpgradeTimelockActive(uint256 unlocksAt);
    error NoGuardianUpdatePending();
    error GuardianUpdateTimelockActive(uint256 unlocksAt);

    // ========== Events ==========

    event IdentityRotationProposed(bytes32 indexed oldIdCom, bytes32 indexed newIdCom, uint256 unlocksAt);
    event IdentityRotated(bytes32 indexed oldIdCom, bytes32 indexed newIdCom);
    event IdentityRotationCancelled(bytes32 indexed cancelledIdCom);

    event ValidatorUpgradeProposed(
        address indexed oldValidator,
        address indexed newValidator,
        bytes32 indexed newIdCom,
        uint256 unlocksAt
    );
    event ValidatorUpgraded(
        address indexed oldValidator,
        address indexed newValidator,
        bytes32 oldIdCom,
        bytes32 newIdCom
    );
    event ValidatorUpgradeCancelled(address indexed cancelledValidator);

    event GuardianUpdateProposed(address indexed oldGuardian, address indexed newGuardian, uint256 unlocksAt);
    event GuardianUpdated(address indexed oldGuardian, address indexed newGuardian);
    event GuardianUpdateCancelled(address indexed cancelledGuardian);
    event AuthEpochBumped(uint64 newAuthEpoch);

    event Paused(bool isPaused);

    // ========== Constructor ==========

    constructor(
        IEntryPoint entryPoint_,
        IPqValidator validator_,
        bytes32 idCom_,
        address guardian_
    ) {
        if (address(entryPoint_) == address(0)) revert InvalidEntryPoint();
        if (
            address(validator_) == address(0) ||
            address(validator_) == address(this) ||
            address(validator_) == address(entryPoint_) ||
            address(validator_).code.length == 0
        ) {
            revert InvalidValidator();
        }
        if (guardian_ == address(this)) revert InvalidGuardian();
        if (!validator_.isValidCommitment(idCom_)) revert InvalidCommitment();

        _entryPoint = entryPoint_;
        validator = validator_;
        idCom = idCom_;
        guardian = guardian_;
    }

    function entryPoint() public view override returns (IEntryPoint) {
        return _entryPoint;
    }

    /// @inheritdoc IERC165
    function supportsInterface(bytes4 interfaceId) public view override(ERC1155Holder) returns (bool) {
        return
            interfaceId == type(IERC1271).interfaceId ||
            interfaceId == type(IERC721Receiver).interfaceId ||
            super.supportsInterface(interfaceId);
    }

    // ========== Account-Scoped PQ & EIP-712 Hybrid Digest Helpers ==========

    /// @notice Account-scoped PQ UserOp message binding `(address(this), guardian, authEpoch, userOpHash)`.
    ///         Prevents pre-Quantum-Sunset harvested PQ signatures from replaying after guardian changes.
    function pqUserOpMessage(bytes32 userOpHash) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked("ZK-ACE:ACCOUNT-OP:v2", address(this), guardian, authEpoch, userOpHash)
        );
    }

    /// @notice Account-scoped PQ EIP-1271 digest binding `(guardian, authEpoch, hash)`.
    ///         Prevents pre-Quantum-Sunset harvested PQ EIP-1271 signatures from replaying after
    ///         guardian changes or `invalidateSignatures()`.
    function pqEip1271Message(bytes32 hash) public view returns (bytes32) {
        return keccak256(abi.encodePacked("ZK-ACE:ACCOUNT-1271:v2", guardian, authEpoch, hash));
    }

    /// @notice EIP-712 domain separator bound to `("ZK-ACE Vault", "2", block.chainid, address(this))`.
    function domainSeparator() public view returns (bytes32) {
        return keccak256(
            abi.encode(_EIP712_DOMAIN_TYPEHASH, _EIP712_NAME_HASH, _EIP712_VERSION_HASH, block.chainid, address(this))
        );
    }

    /// @notice EIP-712 typed digest signed by the classical hardware `guardian` for UserOps.
    ///         Replaces blind `personal_sign` hashes with human-readable structured data (`\x19\x01`).
    function hybridUserOpDigest(bytes32 userOpHash, uint256 nonce_) public view returns (bytes32) {
        bytes32 structHash = keccak256(abi.encode(HYBRID_USEROP_TYPEHASH, userOpHash, nonce_, authEpoch));
        return MessageHashUtils.toTypedDataHash(domainSeparator(), structHash);
    }

    /// @notice EIP-712 typed digest signed by the classical hardware `guardian` for EIP-1271.
    function hybridEip1271Digest(bytes32 hash) public view returns (bytes32) {
        bytes32 structHash = keccak256(abi.encode(HYBRID_EIP1271_TYPEHASH, hash, authEpoch));
        return MessageHashUtils.toTypedDataHash(domainSeparator(), structHash);
    }

    // ========== ERC-4337 Signature Validation ==========

    /// @dev Validates `userOp.signature` via `validator` (Pure PQ when `guardian == address(0)`)
    ///      or 2-of-2 Hybrid (`pqSig || ecSig(65B)` when `guardian != address(0)`).
    ///      Never reverts on invalid/malformed signatures; always evaluates `validator.verify`
    ///      before returning so bundlers estimate full verification gas accurately.
    function _validateSignature(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash
    ) internal override returns (uint256 validationData) {
        uint256 currentNonce = zkNonce;
        address activeGuardian = guardian;

        if (activeGuardian == address(0)) {
            bool pqOk = _verifyPqUserOp(userOpHash, currentNonce, userOp.signature);
            if (!pqOk) return _SIG_VALIDATION_FAILED;
            zkNonce = currentNonce + 1;
            return 0;
        }

        // 2-of-2 Hybrid mode: signature layout is `pqSig || ecSig (65 bytes)`
        uint256 sigLen = userOp.signature.length;
        if (sigLen <= _ECDSA_SIG_LEN) {
            return _SIG_VALIDATION_FAILED;
        }

        uint256 pqLen = sigLen - _ECDSA_SIG_LEN;
        bytes calldata pqSig = userOp.signature[:pqLen];
        bytes calldata ecSig = userOp.signature[pqLen:];

        // Evaluate BOTH PQ and ECDSA without short-circuiting before PQ verification
        // so dummy-signature gas estimation measures true PQ verification gas.
        bool pqValid = _verifyPqUserOp(userOpHash, currentNonce, pqSig);
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecoverCalldata(
            hybridUserOpDigest(userOpHash, currentNonce),
            ecSig
        );
        bool ecValid = (err == ECDSA.RecoverError.NoError && recovered == activeGuardian);

        if (!pqValid || !ecValid) {
            return _SIG_VALIDATION_FAILED;
        }

        zkNonce = currentNonce + 1;
        return 0;
    }

    function _verifyPqUserOp(
        bytes32 userOpHash,
        uint256 currentNonce,
        bytes calldata pqSig
    ) internal view returns (bool) {
        bytes32 scopedMsg = pqUserOpMessage(userOpHash);
        try validator.verify(idCom, scopedMsg, currentNonce, block.chainid, pqSig) returns (bool ok) {
            return ok;
        } catch {
            return false;
        }
    }

    // ========== EIP-1271 Off-Chain Signature Verification ==========

    /// @inheritdoc IERC1271
    function isValidSignature(bytes32 hash, bytes calldata signature)
        external
        view
        override
        returns (bytes4 magicValue)
    {
        if (paused) return 0xffffffff;

        address activeGuardian = guardian;
        bytes32 scopedDigest = pqEip1271Message(hash);
        if (activeGuardian == address(0)) {
            try validator.verifyEip1271(idCom, address(this), scopedDigest, block.chainid, signature) returns (bool ok) {
                if (ok) return _EIP1271_MAGIC_VALUE;
            } catch {}
            return 0xffffffff;
        }

        uint256 sigLen = signature.length;
        if (sigLen <= _ECDSA_SIG_LEN) return 0xffffffff;

        uint256 pqLen = sigLen - _ECDSA_SIG_LEN;
        bytes calldata pqSig = signature[:pqLen];
        bytes calldata ecSig = signature[pqLen:];

        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecoverCalldata(
            hybridEip1271Digest(hash),
            ecSig
        );
        if (err != ECDSA.RecoverError.NoError || recovered != activeGuardian) {
            return 0xffffffff;
        }

        try validator.verifyEip1271(idCom, address(this), scopedDigest, block.chainid, pqSig) returns (bool ok) {
            if (ok) return _EIP1271_MAGIC_VALUE;
        } catch {}

        return 0xffffffff;
    }

    // ========== Identity Rotation (48h Timelock) ==========

    function proposeIdentityRotation(bytes32 newIdCom) external {
        _requireForExecute();
        if (!validator.isValidCommitment(newIdCom)) revert InvalidCommitment();
        if (newIdCom == idCom) revert SameCommitment();

        pendingIdCom = newIdCom;
        rotationUnlocksAt = block.timestamp + TIMELOCK_DELAY;
        emit IdentityRotationProposed(idCom, newIdCom, rotationUnlocksAt);
    }

    function confirmIdentityRotation() external {
        _requireForExecute();
        bytes32 nextIdCom = pendingIdCom;
        if (nextIdCom == bytes32(0)) revert NoRotationPending();
        if (block.timestamp < rotationUnlocksAt) revert RotationTimelockActive(rotationUnlocksAt);
        if (!validator.isValidCommitment(nextIdCom)) revert InvalidCommitment();

        bytes32 oldIdCom = idCom;
        idCom = nextIdCom;
        pendingIdCom = bytes32(0);
        rotationUnlocksAt = 0;
        uint64 nextEpoch;
        unchecked {
            nextEpoch = authEpoch + 1;
        }
        authEpoch = nextEpoch;
        emit IdentityRotated(oldIdCom, nextIdCom);
        emit AuthEpochBumped(nextEpoch);
    }

    /// @notice Cancel a pending identity rotation (allowed even while paused).
    function cancelIdentityRotation() external {
        _requireFromEntryPoint();
        bytes32 cancelled = pendingIdCom;
        pendingIdCom = bytes32(0);
        rotationUnlocksAt = 0;
        emit IdentityRotationCancelled(cancelled);
    }

    // ========== Validator Upgrade (48h Timelock) ==========

    /// @notice Propose upgrading to a new post-quantum validator (e.g., SPHINCS- -> STARK v2,
    ///         or to a future Ethereum PQ precompile) along with the new canonical identity commitment.
    function proposeValidatorUpgrade(IPqValidator newValidator, bytes32 newIdCom) external {
        _requireForExecute();
        if (
            address(newValidator) == address(0) ||
            address(newValidator) == address(this) ||
            address(newValidator) == address(_entryPoint) ||
            address(newValidator).code.length == 0
        ) {
            revert InvalidValidator();
        }
        if (!newValidator.isValidCommitment(newIdCom)) revert InvalidCommitment();

        pendingValidator = newValidator;
        pendingValidatorIdCom = newIdCom;
        validatorUpgradeUnlocksAt = block.timestamp + TIMELOCK_DELAY;

        emit ValidatorUpgradeProposed(address(validator), address(newValidator), newIdCom, validatorUpgradeUnlocksAt);
    }

    /// @notice Finalize a pending validator upgrade after the 48-hour timelock expires.
    function confirmValidatorUpgrade() external {
        _requireForExecute();
        IPqValidator nextValidator = pendingValidator;
        bytes32 nextIdCom = pendingValidatorIdCom;
        if (address(nextValidator) == address(0)) revert NoValidatorUpgradePending();
        if (block.timestamp < validatorUpgradeUnlocksAt) {
            revert ValidatorUpgradeTimelockActive(validatorUpgradeUnlocksAt);
        }
        if (
            address(nextValidator) == address(this) ||
            address(nextValidator) == address(_entryPoint) ||
            address(nextValidator).code.length == 0
        ) {
            revert InvalidValidator();
        }
        if (!nextValidator.isValidCommitment(nextIdCom)) revert InvalidCommitment();

        address oldValidator = address(validator);
        bytes32 oldIdCom = idCom;

        validator = nextValidator;
        idCom = nextIdCom;

        // Clear upgrade state and any stale identity rotation queued for the old validator.
        pendingValidator = IPqValidator(address(0));
        pendingValidatorIdCom = bytes32(0);
        validatorUpgradeUnlocksAt = 0;
        pendingIdCom = bytes32(0);
        rotationUnlocksAt = 0;
        uint64 nextEpoch;
        unchecked {
            nextEpoch = authEpoch + 1;
        }
        authEpoch = nextEpoch;

        emit ValidatorUpgraded(oldValidator, address(nextValidator), oldIdCom, nextIdCom);
        emit AuthEpochBumped(nextEpoch);
    }

    /// @notice Cancel a pending validator upgrade (allowed even while paused).
    function cancelValidatorUpgrade() external {
        _requireFromEntryPoint();
        address cancelled = address(pendingValidator);
        pendingValidator = IPqValidator(address(0));
        pendingValidatorIdCom = bytes32(0);
        validatorUpgradeUnlocksAt = 0;
        emit ValidatorUpgradeCancelled(cancelled);
    }

    // ========== 2-of-2 Hybrid Guardian Management (48h Timelock) ==========

    /// @notice Propose enabling, rotating, or disabling (`address(0)`) the classical hardware cosigner.
    function proposeGuardianUpdate(address newGuardian) external {
        _requireForExecute();
        if (newGuardian == address(this)) revert InvalidGuardian();
        if (newGuardian == guardian) revert SameGuardian();

        pendingGuardian = newGuardian;
        guardianUpdatePending = true;
        guardianUpdateUnlocksAt = block.timestamp + TIMELOCK_DELAY;
        emit GuardianUpdateProposed(guardian, newGuardian, guardianUpdateUnlocksAt);
    }

    /// @notice Finalize a pending guardian update after the 48-hour timelock expires.
    function confirmGuardianUpdate() external {
        _requireForExecute();
        if (!guardianUpdatePending) revert NoGuardianUpdatePending();
        if (block.timestamp < guardianUpdateUnlocksAt) {
            revert GuardianUpdateTimelockActive(guardianUpdateUnlocksAt);
        }

        address oldGuardian = guardian;
        address nextGuardian = pendingGuardian;
        if (nextGuardian == address(this)) revert InvalidGuardian();
        guardian = nextGuardian;
        pendingGuardian = address(0);
        guardianUpdatePending = false;
        guardianUpdateUnlocksAt = 0;
        uint64 nextEpoch;
        unchecked {
            nextEpoch = authEpoch + 1;
        }
        authEpoch = nextEpoch;
        emit GuardianUpdated(oldGuardian, nextGuardian);
        emit AuthEpochBumped(nextEpoch);
    }

    /// @notice Immediately bump `authEpoch` to mass-revoke all outstanding EIP-1271 signatures
    ///         (e.g., Permit2 / Seaport / CoW Swap orders) and pre-signed UserOps. Allowed even while paused.
    function invalidateSignatures() external {
        _requireFromEntryPoint();
        uint64 nextEpoch;
        unchecked {
            nextEpoch = authEpoch + 1;
        }
        authEpoch = nextEpoch;
        emit AuthEpochBumped(nextEpoch);
    }

    /// @notice Cancel a pending guardian update (allowed even while paused).
    function cancelGuardianUpdate() external {
        _requireFromEntryPoint();
        address cancelled = pendingGuardian;
        pendingGuardian = address(0);
        guardianUpdatePending = false;
        guardianUpdateUnlocksAt = 0;
        emit GuardianUpdateCancelled(cancelled);
    }

    // ========== Emergency Pause ==========

    function _requireForExecute() internal view override {
        _requireFromEntryPoint();
        if (paused) revert AccountPaused();
    }

    /// @notice Pause or unpause the vault. Requires valid authorization via EntryPoint; bypasses
    ///         the paused guard so the rightful owner can always unpause.
    function setPaused(bool _paused) external {
        _requireFromEntryPoint();
        paused = _paused;
        emit Paused(_paused);
    }

    // ========== EntryPoint Deposit Helpers ==========

    function getDeposit() external view returns (uint256) {
        return entryPoint().balanceOf(address(this));
    }

    function addDeposit() external payable {
        entryPoint().depositTo{value: msg.value}(address(this));
    }

    function withdrawDepositTo(address payable withdrawAddress, uint256 amount) external {
        _requireForExecute();
        entryPoint().withdrawTo(withdrawAddress, amount);
    }

    /// @notice Allow receiving native ETH.
    receive() external payable {}
}
