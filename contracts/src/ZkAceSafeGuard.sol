// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import "./IPqValidator.sol";

/// @notice Minimal Safe v1.3.0 / v1.4.1 / v1.5.0 interface used by `ZkAceSafeGuard`.
interface ISafeMinimal {
    enum Operation {
        Call,
        DelegateCall
    }

    function nonce() external view returns (uint256);

    function getTransactionHash(
        address to,
        uint256 value,
        bytes calldata data,
        Operation operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address refundReceiver,
        uint256 _nonce
    ) external view returns (bytes32);

    function execTransaction(
        address to,
        uint256 value,
        bytes calldata data,
        Operation operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes memory signatures
    ) external payable returns (bool success);
}

/// @notice Exact Safe `ITransactionGuard` interface (ERC-165 interfaceId `0xe6d7a83a` on Safe v1.3.0 / v1.4.1 / v1.5.0).
interface ISafeTransactionGuard is IERC165 {
    function checkTransaction(
        address to,
        uint256 value,
        bytes memory data,
        ISafeMinimal.Operation operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes memory signatures,
        address msgSender
    ) external;

    function checkAfterExecution(bytes32 txHash, bool success) external;
}

/// @title ZkAceSafeGuard
/// @notice Formally Verified Post-Quantum Transaction Guard for Existing Safe v1.3.0 / v1.4.1 / v1.5.0 Multisigs.
///
/// @dev Zero-asset-migration bolt-on post-quantum deadbolt for existing Safes:
///      - **Immutable, Adminless Singleton:** Deployed once via universal CREATE2; no owner, no proxy, no upgrade key.
///      - **Mandatory 2-Factor Hybrid Defense:** Once enabled by a Safe, EVERY `Safe.execTransaction` requires BOTH
///        the Safe's existing ECDSA threshold AND a valid post-quantum signature verified by `cfg.validator`
///        (`SphincsC7Validator` 1-of-1 OR `PqMultisigValidator` M-of-N social recovery / institutional threshold).
///      - **Zero Typo-Lockout (Mandatory Proof-of-Possession):** `enable(...)` requires a live, verified PQ signature
///        proving possession of the enrolled `(validator, idCom)` before activation or rotation.
///      - **Zero Attach-Before-Configure Lockout:** If a Safe calls `setGuard(this)` before calling `enable(...)`,
///        `cfg.active` is `false` and `checkTransaction` passes through cleanly instead of bricking the Safe.
///      - **Two UX Paths (Zero Safe UI Breakage):**
///        1. *2-Tx Safe UI Flow:* Any relayer/signer calls `approveTxHash(safe, safeTxHash, pqSig)` (idempotent —
///           cannot be front-run griefed!), then Safe owners execute normally in the Safe web/mobile UI.
///        2. *1-Tx Atomic Flow (`approveAndExec`):* Approves `safeTxHash` in Cancun transient storage (`TSTORE`,
///           zero persistent SSTORE gas!) and immediately invokes `ISafeMinimal(safe).execTransaction(...)`.
///      - **Strict Cross-Safe, Cross-Chain & Cross-Protocol Domain Separation:**
///        - Approval digest: `keccak256("ZK-ACE:SAFE-GUARD:v1", block.chainid, address(this), safe, pqEpoch, safeTxHash)`
///        - Proof-of-Possession digest: `keccak256("ZK-ACE:SAFE-POP:v1", block.chainid, address(this), safe, nextEpoch, validator, idCom)`
///        - Monotonic `pqEpoch` increments (checked `uint64`) on `enable`, `disable`, and `revokeApprovals`,
///          immediately invalidating all unexecuted prior-epoch approvals.
///      - **Important Safe v1.3/v1.4 Security Scope Note:** In Safe v1.3.0 and v1.4.1, `ModuleManager.execTransactionFromModule`
///        does NOT invoke `TransactionGuard`. Safes must audit or disable legacy ECDSA-controlled modules before relying
///        solely on a `TransactionGuard` for post-quantum defense.
contract ZkAceSafeGuard is ISafeTransactionGuard {
    /// @notice Exact Safe `ITransactionGuard` ERC-165 interface ID (`0xe6d7a83a`).
    bytes4 public constant SAFE_GUARD_INTERFACE_ID = type(ISafeTransactionGuard).interfaceId;

    /// @notice Domain-separated Cancun transient-storage base slot (`keccak256("ZK-ACE:SAFE-TSTORE:v1")`).
    bytes32 private constant _TRANSIENT_BASE_SLOT = keccak256("ZK-ACE:SAFE-TSTORE:v1");

    struct SafeConfig {
        IPqValidator validator;
        uint64 pqEpoch;
        bool active;
        bytes32 idCom;
    }

    /// @notice Per-Safe post-quantum deadbolt configuration (strictly isolated by Safe address).
    mapping(address safe => SafeConfig) public configs;

    /// @notice Persistent PQ approvals keyed by `(safe, pqEpoch, safeTxHash)` for standard 2-tx Safe UI flows.
    mapping(address safe => mapping(uint64 epoch => mapping(bytes32 safeTxHash => bool))) public approvedTxHashes;

    // ========== Errors ==========

    error InvalidValidator();
    error InvalidCommitment();
    error InvalidProofOfPossession();
    error GuardNotActive();
    error InvalidPqSignature();
    error MissingPqApproval(address safe, bytes32 safeTxHash);
    error InvalidSafeNonce();

    // ========== Events ==========

    event PqGuardEnabled(address indexed safe, address indexed validator, bytes32 indexed idCom, uint64 pqEpoch);
    event PqGuardDisabled(address indexed safe, uint64 pqEpoch);
    event PqApprovalsRevoked(address indexed safe, uint64 newPqEpoch);
    event SafeTxPqApproved(address indexed safe, uint64 indexed pqEpoch, bytes32 indexed safeTxHash, bool transientOnly);
    event SafeTxPqConsumed(address indexed safe, uint64 indexed pqEpoch, bytes32 indexed safeTxHash);

    // ========== ERC-165 ==========

    /// @inheritdoc IERC165
    function supportsInterface(bytes4 interfaceId) external pure override returns (bool) {
        return interfaceId == SAFE_GUARD_INTERFACE_ID || interfaceId == type(IERC165).interfaceId;
    }

    // ========== Domain-Separated PQ Message Helpers ==========

    /// @notice Domain-separated PQ message required to approve `safeTxHash` for `(block.chainid, this, safe, pqEpoch)`.
    function pqSafeApprovalMessage(address safe, uint64 pqEpoch, bytes32 safeTxHash) public view returns (bytes32) {
        return keccak256(abi.encodePacked("ZK-ACE:SAFE-GUARD:v1", block.chainid, address(this), safe, pqEpoch, safeTxHash));
    }

    /// @notice Domain-separated Proof-of-Possession message required when enrolling or rotating `(validator, idCom)`.
    function pqProofOfPossessionMessage(
        address safe,
        uint64 nextEpoch,
        IPqValidator validator,
        bytes32 idCom
    ) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked("ZK-ACE:SAFE-POP:v1", block.chainid, address(this), safe, nextEpoch, address(validator), idCom)
        );
    }

    /// @notice Returns true iff `safe` has an active guard and a persistent PQ approval for `safeTxHash` at its current epoch.
    function isApproved(address safe, bytes32 safeTxHash) external view returns (bool) {
        SafeConfig storage cfg = configs[safe];
        return cfg.active && approvedTxHashes[safe][cfg.pqEpoch][safeTxHash];
    }

    // ========== Per-Safe Lifecycle Management (`msg.sender == safe`) ==========

    /// @notice Enroll or rotate the calling Safe's post-quantum validator and commitment.
    ///         Requires a live verified Proof-of-Possession signature (`popSig`) from the NEW `(validator, idCom)`
    ///         so mistyped commitments or misconfigured multisigs can NEVER lock out a Safe.
    ///         Increments `pqEpoch` atomically to invalidate any unexecuted prior-epoch approvals.
    function enable(IPqValidator validator, bytes32 idCom, bytes calldata popSig) external {
        if (
            address(validator) == address(0) ||
            address(validator) == address(this) ||
            address(validator) == msg.sender ||
            address(validator).code.length == 0
        ) {
            revert InvalidValidator();
        }
        if (!validator.isValidCommitment(idCom)) {
            revert InvalidCommitment();
        }

        SafeConfig storage cfg = configs[msg.sender];
        uint64 nextEpoch = cfg.pqEpoch + 1;

        bytes32 popMsg = pqProofOfPossessionMessage(msg.sender, nextEpoch, validator, idCom);
        bool popOk = false;
        try validator.verify(idCom, popMsg, uint256(nextEpoch), block.chainid, popSig) returns (bool v) {
            popOk = v;
        } catch {
            popOk = false;
        }
        if (!popOk) {
            revert InvalidProofOfPossession();
        }

        cfg.validator = validator;
        cfg.idCom = idCom;
        cfg.pqEpoch = nextEpoch;
        cfg.active = true;

        emit PqGuardEnabled(msg.sender, address(validator), idCom, nextEpoch);
    }

    /// @notice Disable PQ enforcement for the calling Safe and bump `pqEpoch` to invalidate stale approvals.
    ///         Can be batched with `safe.setGuard(address(0))` for a clean uninstall.
    function disable() external {
        SafeConfig storage cfg = configs[msg.sender];
        uint64 nextEpoch = cfg.pqEpoch + 1;
        cfg.active = false;
        cfg.pqEpoch = nextEpoch;
        emit PqGuardDisabled(msg.sender, nextEpoch);
    }

    /// @notice Immediately mass-revoke all unexecuted PQ approvals for the calling Safe by bumping `pqEpoch`.
    function revokeApprovals() external {
        SafeConfig storage cfg = configs[msg.sender];
        uint64 nextEpoch = cfg.pqEpoch + 1;
        cfg.pqEpoch = nextEpoch;
        emit PqApprovalsRevoked(msg.sender, nextEpoch);
    }

    // ========== Post-Quantum Approval Paths (2-Tx Safe UI & 1-Tx Atomic Transient) ==========

    /// @notice Verify a post-quantum signature and persist approval for `(safe, pqEpoch, safeTxHash)`.
    ///         Idempotent if already approved (prevents front-running griefing by mempool observers).
    function approveTxHash(address safe, bytes32 safeTxHash, bytes calldata pqSig) external {
        SafeConfig storage cfg = configs[safe];
        if (!cfg.active) revert GuardNotActive();

        uint64 epoch = cfg.pqEpoch;
        if (approvedTxHashes[safe][epoch][safeTxHash]) {
            return;
        }

        _verifyApprovalSig(cfg, safe, epoch, safeTxHash, pqSig);
        approvedTxHashes[safe][epoch][safeTxHash] = true;
        emit SafeTxPqApproved(safe, epoch, safeTxHash, false);
    }

    /// @notice Single-transaction atomic execution: verifies `pqSig`, stores approval in Cancun transient
    ///         storage (`TSTORE` — zero persistent SSTORE cost), and immediately executes `Safe.execTransaction`.
    ///         Eliminates mempool griefing and requires only ONE on-chain transaction!
    function approveAndExec(
        ISafeMinimal safe,
        address to,
        uint256 value,
        bytes calldata data,
        ISafeMinimal.Operation operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes calldata safeSignatures,
        bytes calldata pqSig
    ) external payable returns (bool success) {
        SafeConfig storage cfg = configs[address(safe)];
        if (!cfg.active) revert GuardNotActive();

        uint256 safeNonce = safe.nonce();
        bytes32 safeTxHash = safe.getTransactionHash(
            to, value, data, operation, safeTxGas, baseGas, gasPrice, gasToken, refundReceiver, safeNonce
        );

        uint64 epoch = cfg.pqEpoch;
        bool setTransient = false;
        bytes32 tSlot;
        if (!approvedTxHashes[address(safe)][epoch][safeTxHash]) {
            _verifyApprovalSig(cfg, address(safe), epoch, safeTxHash, pqSig);
            tSlot = _transientSlot(address(safe), epoch, safeTxHash);
            assembly ("memory-safe") {
                tstore(tSlot, 1)
            }
            setTransient = true;
            emit SafeTxPqApproved(address(safe), epoch, safeTxHash, true);
        }

        success = safe.execTransaction{value: msg.value}(
            to, value, data, operation, safeTxGas, baseGas, gasPrice, gasToken, refundReceiver, safeSignatures
        );

        // Defense-in-depth: guarantee transient approval NEVER outlives `approveAndExec`
        // even if `safe` did not call `checkTransaction` (e.g., guard not yet attached via `setGuard`).
        if (setTransient) {
            assembly ("memory-safe") {
                tstore(tSlot, 0)
            }
        }
    }

    // ========== Safe ITransactionGuard Hooks ==========

    /// @inheritdoc ISafeTransactionGuard
    /// @dev Called by Safe v1.3.0 / v1.4.1 / v1.5.0 inside `execTransaction` AFTER `nonce++` and `checkSignatures`,
    ///      and strictly BEFORE `execute(...)`. Therefore `ISafeMinimal(msg.sender).nonce() - 1` is the exact tx nonce.
    function checkTransaction(
        address to,
        uint256 value,
        bytes memory data,
        ISafeMinimal.Operation operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes memory,
        address
    ) external override {
        SafeConfig storage cfg = configs[msg.sender];
        if (!cfg.active) {
            // Unconfigured Safe pass-through: prevents accidental lockout if `setGuard` ran before `enable`.
            return;
        }

        uint256 postIncrementNonce = ISafeMinimal(msg.sender).nonce();
        if (postIncrementNonce == 0) revert InvalidSafeNonce();
        uint256 usedNonce = postIncrementNonce - 1;

        bytes32 safeTxHash = ISafeMinimal(msg.sender).getTransactionHash(
            to, value, data, operation, safeTxGas, baseGas, gasPrice, gasToken, refundReceiver, usedNonce
        );

        uint64 epoch = cfg.pqEpoch;
        bytes32 tSlot = _transientSlot(msg.sender, epoch, safeTxHash);
        uint256 tApproved;
        assembly ("memory-safe") {
            tApproved := tload(tSlot)
        }

        if (tApproved == 1) {
            assembly ("memory-safe") {
                tstore(tSlot, 0)
            }
            emit SafeTxPqConsumed(msg.sender, epoch, safeTxHash);
            return;
        }

        if (approvedTxHashes[msg.sender][epoch][safeTxHash]) {
            delete approvedTxHashes[msg.sender][epoch][safeTxHash];
            emit SafeTxPqConsumed(msg.sender, epoch, safeTxHash);
            return;
        }

        revert MissingPqApproval(msg.sender, safeTxHash);
    }

    /// @inheritdoc ISafeTransactionGuard
    function checkAfterExecution(bytes32, bool) external pure override {}

    // ========== Internal Helpers ==========

    function _verifyApprovalSig(
        SafeConfig storage cfg,
        address safe,
        uint64 epoch,
        bytes32 safeTxHash,
        bytes calldata pqSig
    ) internal view {
        bytes32 scopedMsg = pqSafeApprovalMessage(safe, epoch, safeTxHash);
        bool ok = false;
        try cfg.validator.verify(cfg.idCom, scopedMsg, uint256(epoch), block.chainid, pqSig) returns (bool v) {
            ok = v;
        } catch {
            ok = false;
        }
        if (!ok) {
            revert InvalidPqSignature();
        }
    }

    function _transientSlot(address safe, uint64 epoch, bytes32 safeTxHash) internal pure returns (bytes32) {
        bytes32 s1 = keccak256(abi.encode(safe, _TRANSIENT_BASE_SLOT));
        bytes32 s2 = keccak256(abi.encode(uint256(epoch), s1));
        return keccak256(abi.encode(safeTxHash, s2));
    }
}
