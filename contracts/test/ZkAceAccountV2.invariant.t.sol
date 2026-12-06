// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "forge-std/Test.sol";
import "account-abstraction/core/BaseAccount.sol";
import "account-abstraction/interfaces/IEntryPoint.sol";
import "account-abstraction/interfaces/PackedUserOperation.sol";
import "../src/IPqValidator.sol";
import "../src/ZkAceAccountV2.sol";

/// @dev Deterministic commitment-and-digest-binding mock PQ validator for stateful invariant fuzzing.
///      Unlike a trivial always-true mock, this validator enforces exact binding to
///      `(idCom, scopedMsgHash, zkNonce, chainId)` and `(idCom, account, scopedDigest, chainId)`
///      so that cross-epoch / post-Quantum-Sunset replay attacks are cryptographically tested.
contract InvariantPqValidator is IPqValidator {
    bool public shouldRevert;

    function setShouldRevert(bool revert_) external {
        shouldRevert = revert_;
    }

    function schemeName() external pure override returns (string memory) {
        return "INVARIANT-PQ-BINDING";
    }

    function isValidCommitment(bytes32 commitment) external pure override returns (bool) {
        uint128 hi = uint128(uint256(commitment) >> 128);
        uint128 lo = uint128(uint256(commitment));
        return hi != 0 && lo != 0;
    }

    function verify(
        bytes32 identityCommitment,
        bytes32 msgHash,
        uint256 zkNonce,
        uint256 chainId,
        bytes calldata signature
    ) external view override returns (bool) {
        if (shouldRevert) revert("invariant-validator-revert");
        return keccak256(signature) == keccak256(abi.encode(identityCommitment, msgHash, zkNonce, chainId));
    }

    function verifyEip1271(
        bytes32 identityCommitment,
        address account,
        bytes32 digest,
        uint256 chainId,
        bytes calldata signature
    ) external view override returns (bool) {
        if (shouldRevert) revert("invariant-validator-revert");
        return keccak256(signature) == keccak256(abi.encode(identityCommitment, account, digest, chainId));
    }
}

/// @dev Benign call target for execute / executeBatch invariant actions.
contract InvariantSink {
    uint256 public calls;

    function ping(uint256) external payable {
        calls++;
    }

    receive() external payable {
        calls++;
    }
}

/// @title ZkAceAccountV2Handler — Stateful Invariant Fuzzing Harness for Unmodified ZkAceAccountV2
/// @notice Exercises the real production `ZkAceAccountV2` contract (zero test overrides) across
///         Pure-PQ, 2-of-2 EIP-712 Hybrid, Quantum Sunset, `authEpoch` mass-revocation, 48h timelocks,
///         emergency pause, `execute` / `executeBatch`, self-brick attempts, and post-sunset replay attacks.
contract ZkAceAccountV2Handler is Test {
    address public constant ENTRY_POINT = address(0x4337000000000000000000000000000000000700);
    bytes4 internal constant EIP1271_MAGIC = 0x1626ba7e;
    bytes4 internal constant EIP1271_INVALID = 0xffffffff;

    ZkAceAccountV2 public account;
    InvariantPqValidator public valA;
    InvariantPqValidator public valB;
    InvariantSink public sink;

    uint256 internal constant GUARDIAN_PK_1 = 0xA11CE1;
    uint256 internal constant GUARDIAN_PK_2 = 0xB0B2;
    address public guardianAddr1;
    address public guardianAddr2;

    // Ghost monotonicity & safety trackers
    uint256 public ghostMaxNonce;
    uint64 public ghostMaxEpoch;
    bool public timelockOrPauseViolated;
    bool public pauseExecutionViolated;
    bool public selfBrickViolated;
    bool public validationSafetyViolated;
    bool public harvestedReplaySucceeded;

    // Harvested pre-epoch PQ signatures (simulating an attacker who captured PQ signatures
    // during 2-of-2 Hybrid mode and tries replaying them after Quantum Sunset or epoch bump)
    bool public hasHarvested1271;
    bytes32 public harvested1271Hash;
    uint64 public harvested1271Epoch;
    bytes public harvested1271PqSig;

    bool public hasHarvestedOp;
    bytes32 public harvestedOpHash;
    uint64 public harvestedOpEpoch;
    uint256 public harvestedOpNonce;
    bytes public harvestedOpPqSig;

    constructor() {
        valA = new InvariantPqValidator();
        valB = new InvariantPqValidator();
        sink = new InvariantSink();
        guardianAddr1 = vm.addr(GUARDIAN_PK_1);
        guardianAddr2 = vm.addr(GUARDIAN_PK_2);

        bytes32 initCom = _canonicalCommitment(1);
        // Start in 2-of-2 Hybrid mode so Quantum Sunset and guardian rotation transitions are heavily fuzzed.
        account = new ZkAceAccountV2(IEntryPoint(ENTRY_POINT), valA, initCom, guardianAddr1);
        vm.deal(address(account), 100 ether);
    }

    function _canonicalCommitment(uint256 seed) internal pure returns (bytes32) {
        uint128 hi = uint128(uint256(keccak256(abi.encode("HI", seed))));
        uint128 lo = uint128(uint256(keccak256(abi.encode("LO", seed))));
        if (hi == 0) hi = 1;
        if (lo == 0) lo = 1;
        return bytes32((uint256(hi) << 128) | uint256(lo));
    }

    function _activeGuardianPk() internal view returns (uint256) {
        address g = account.guardian();
        if (g == guardianAddr1) return GUARDIAN_PK_1;
        if (g == guardianAddr2) return GUARDIAN_PK_2;
        return 0;
    }

    function _signEcdsa(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _makeOp(bytes memory sig) internal view returns (PackedUserOperation memory) {
        return PackedUserOperation({
            sender: address(account),
            nonce: 0,
            initCode: "",
            callData: "",
            accountGasLimits: bytes32(0),
            preVerificationGas: 0,
            gasFees: bytes32(0),
            paymasterAndData: "",
            signature: sig
        });
    }

    function _syncMonotonicGhosts() internal {
        uint256 n = account.zkNonce();
        uint64 e = account.authEpoch();
        if (n < ghostMaxNonce || e < ghostMaxEpoch) {
            validationSafetyViolated = true;
        }
        if (n > ghostMaxNonce) ghostMaxNonce = n;
        if (e > ghostMaxEpoch) ghostMaxEpoch = e;
    }

    // ========== 1. UserOp Validation (Valid & Adversarial) ==========

    function action_validateValidUserOp(bytes32 userOpHash) public {
        uint256 beforeNonce = account.zkNonce();
        bytes32 scopedMsg = account.pqUserOpMessage(userOpHash);
        bytes memory pqSig = abi.encode(account.idCom(), scopedMsg, beforeNonce, block.chainid);

        bytes memory fullSig;
        address g = account.guardian();
        if (g == address(0)) {
            fullSig = pqSig;
        } else {
            uint256 pk = _activeGuardianPk();
            if (pk == 0) return;
            bytes32 eip712Digest = account.hybridUserOpDigest(userOpHash, beforeNonce);
            fullSig = bytes.concat(pqSig, _signEcdsa(pk, eip712Digest));
        }

        valA.setShouldRevert(false);
        valB.setShouldRevert(false);

        vm.prank(ENTRY_POINT);
        uint256 res = account.validateUserOp(_makeOp(fullSig), userOpHash, 0);
        if (res != 0 || account.zkNonce() != beforeNonce + 1) {
            validationSafetyViolated = true;
        }
        _syncMonotonicGhosts();
    }

    function action_validateInvalidOrRevertingUserOp(
        bytes32 userOpHash,
        uint8 mode,
        bytes32 badWord
    ) public {
        uint256 beforeNonce = account.zkNonce();
        uint256 m = mode % 4;
        bytes memory badSig;

        if (m == 0) {
            // Validator unexpectedly reverts — must NEVER revert validateUserOp
            valA.setShouldRevert(true);
            valB.setShouldRevert(true);
            badSig = abi.encodePacked(badWord, badWord, bytes1(0x1b));
        } else if (m == 1) {
            // Short (<=65B) malformed signature
            valA.setShouldRevert(false);
            valB.setShouldRevert(false);
            badSig = abi.encodePacked(badWord);
        } else if (m == 2) {
            // Valid PQ sig paired with WRONG ECDSA signer (relevant in Hybrid mode)
            valA.setShouldRevert(false);
            valB.setShouldRevert(false);
            if (account.guardian() == address(0)) {
                badSig = abi.encodePacked(badWord, bytes32(uint256(1)));
            } else {
                bytes32 scopedMsg = account.pqUserOpMessage(userOpHash);
                bytes memory pqSig = abi.encode(account.idCom(), scopedMsg, beforeNonce, block.chainid);
                uint256 wrongPk = 0xDEADBEEF;
                bytes memory wrongEc = _signEcdsa(wrongPk, account.hybridUserOpDigest(userOpHash, beforeNonce));
                badSig = bytes.concat(pqSig, wrongEc);
            }
        } else {
            // Invalid PQ sig paired with VALID ECDSA guardian sig (Shor attack on ECDSA)
            valA.setShouldRevert(false);
            valB.setShouldRevert(false);
            bytes memory bogusPq = abi.encode(bytes32(uint256(999)), badWord);
            uint256 pk = _activeGuardianPk();
            if (pk != 0) {
                bytes memory validEc = _signEcdsa(pk, account.hybridUserOpDigest(userOpHash, beforeNonce));
                badSig = bytes.concat(bogusPq, validEc);
            } else {
                badSig = bogusPq;
            }
        }

        vm.prank(ENTRY_POINT);
        try account.validateUserOp(_makeOp(badSig), userOpHash, 0) returns (uint256 res) {
            if (res != 1 || account.zkNonce() != beforeNonce) {
                validationSafetyViolated = true;
            }
        } catch {
            // ERC-4337 validateUserOp must never revert on bad/reverting signatures
            validationSafetyViolated = true;
        }

        valA.setShouldRevert(false);
        valB.setShouldRevert(false);
        _syncMonotonicGhosts();
    }

    // ========== 2. Harvest & Replay Attack Testing (Post-Sunset / Post-Epoch) ==========

    function action_harvestPqSignatures(bytes32 digest1271, bytes32 opHash) public {
        // Record valid PQ-only signatures bound to the current epoch so we can try replaying
        // them later after Quantum Sunset, guardian rotation, or `invalidateSignatures()`.
        uint64 ep = account.authEpoch();
        bytes32 scoped1271 = account.pqEip1271Message(digest1271);
        harvested1271Hash = digest1271;
        harvested1271Epoch = ep;
        harvested1271PqSig = abi.encode(account.idCom(), address(account), scoped1271, block.chainid);
        hasHarvested1271 = true;

        uint256 curNonce = account.zkNonce();
        bytes32 scopedOp = account.pqUserOpMessage(opHash);
        harvestedOpHash = opHash;
        harvestedOpEpoch = ep;
        harvestedOpNonce = curNonce;
        harvestedOpPqSig = abi.encode(account.idCom(), scopedOp, curNonce, block.chainid);
        hasHarvestedOp = true;
    }

    function action_attemptHarvestedReplay() public {
        uint64 curEpoch = account.authEpoch();

        if (hasHarvested1271 && curEpoch > harvested1271Epoch) {
            bytes4 magic = account.isValidSignature(harvested1271Hash, harvested1271PqSig);
            if (magic == EIP1271_MAGIC) {
                harvestedReplaySucceeded = true;
            }
        }

        if (hasHarvestedOp && curEpoch > harvestedOpEpoch) {
            uint256 beforeNonce = account.zkNonce();
            vm.prank(ENTRY_POINT);
            uint256 res = account.validateUserOp(_makeOp(harvestedOpPqSig), harvestedOpHash, 0);
            if (res == 0 || account.zkNonce() != beforeNonce) {
                harvestedReplaySucceeded = true;
            }
        }
        _syncMonotonicGhosts();
    }

    // ========== 3. Execution, Batch Execution & EIP-1271 Pause Checks ==========

    function action_executeAndBatch(uint256 valSeed, bool doBatch) public {
        uint256 val = bound(valSeed, 0, 0.01 ether);
        bool isPaused = account.paused();

        vm.prank(ENTRY_POINT);
        if (!doBatch) {
            try account.execute(address(sink), val, abi.encodeWithSelector(sink.ping.selector, val)) {
                if (isPaused) pauseExecutionViolated = true;
            } catch {
                if (!isPaused) pauseExecutionViolated = true;
            }
        } else {
            BaseAccount.Call[] memory calls = new BaseAccount.Call[](2);
            calls[0] = BaseAccount.Call({
                target: address(sink),
                value: val,
                data: abi.encodeWithSelector(sink.ping.selector, 1)
            });
            calls[1] = BaseAccount.Call({
                target: address(sink),
                value: 0,
                data: abi.encodeWithSelector(sink.ping.selector, 2)
            });
            try account.executeBatch(calls) {
                if (isPaused) pauseExecutionViolated = true;
            } catch {
                if (!isPaused) pauseExecutionViolated = true;
            }
        }
    }

    function action_checkEip1271(bytes32 digest) public {
        bytes32 scoped = account.pqEip1271Message(digest);
        bytes memory pqSig = abi.encode(account.idCom(), address(account), scoped, block.chainid);

        bytes memory fullSig;
        address g = account.guardian();
        if (g == address(0)) {
            fullSig = pqSig;
        } else {
            uint256 pk = _activeGuardianPk();
            if (pk == 0) return;
            fullSig = bytes.concat(pqSig, _signEcdsa(pk, account.hybridEip1271Digest(digest)));
        }

        bytes4 res = account.isValidSignature(digest, fullSig);
        if (account.paused()) {
            if (res != EIP1271_INVALID) pauseExecutionViolated = true;
        } else {
            if (res != EIP1271_MAGIC) validationSafetyViolated = true;
        }
    }

    // ========== 4. Governance, 48h Timelocks, Quantum Sunset & Pause ==========

    function action_setPaused(bool p) public {
        vm.prank(ENTRY_POINT);
        account.setPaused(p);
    }

    function action_invalidateSignatures() public {
        uint64 beforeEpoch = account.authEpoch();
        vm.prank(ENTRY_POINT);
        account.invalidateSignatures();
        if (account.authEpoch() != beforeEpoch + 1) {
            validationSafetyViolated = true;
        }
        _syncMonotonicGhosts();
    }

    function action_proposeIdentityRotation(uint256 seed) public {
        bytes32 nextCom = _canonicalCommitment(seed);
        if (nextCom == account.idCom()) nextCom = _canonicalCommitment(seed ^ 0x55aa);
        bool isPaused = account.paused();

        vm.prank(ENTRY_POINT);
        try account.proposeIdentityRotation(nextCom) {
            if (isPaused) timelockOrPauseViolated = true;
        } catch {
            // Expected when paused
        }
    }

    function action_confirmIdentityRotation() public {
        bool shouldRevert =
            account.paused() ||
            account.pendingIdCom() == bytes32(0) ||
            block.timestamp < account.rotationUnlocksAt();

        uint64 beforeEpoch = account.authEpoch();
        vm.prank(ENTRY_POINT);
        try account.confirmIdentityRotation() {
            if (shouldRevert) timelockOrPauseViolated = true;
            if (account.authEpoch() != beforeEpoch + 1) validationSafetyViolated = true;
        } catch {
            if (!shouldRevert) timelockOrPauseViolated = true;
        }
        _syncMonotonicGhosts();
    }

    function action_cancelIdentityRotation() public {
        vm.prank(ENTRY_POINT);
        account.cancelIdentityRotation();
    }

    function action_proposeValidatorUpgrade(bool useValB, uint256 seed) public {
        IPqValidator targetVal = useValB ? valB : valA;
        bytes32 nextCom = _canonicalCommitment(seed);
        bool isPaused = account.paused();

        vm.prank(ENTRY_POINT);
        try account.proposeValidatorUpgrade(targetVal, nextCom) {
            if (isPaused) timelockOrPauseViolated = true;
        } catch {
            // Expected when paused
        }
    }

    function action_confirmValidatorUpgrade() public {
        bool shouldRevert =
            account.paused() ||
            address(account.pendingValidator()) == address(0) ||
            block.timestamp < account.validatorUpgradeUnlocksAt();

        uint64 beforeEpoch = account.authEpoch();
        vm.prank(ENTRY_POINT);
        try account.confirmValidatorUpgrade() {
            if (shouldRevert) timelockOrPauseViolated = true;
            if (account.authEpoch() != beforeEpoch + 1) validationSafetyViolated = true;
        } catch {
            if (!shouldRevert) timelockOrPauseViolated = true;
        }
        _syncMonotonicGhosts();
    }

    function action_cancelValidatorUpgrade() public {
        vm.prank(ENTRY_POINT);
        account.cancelValidatorUpgrade();
    }

    function action_proposeGuardianUpdate(uint8 targetChoice) public {
        uint256 c = targetChoice % 3;
        address nextGuardian = c == 0 ? address(0) : (c == 1 ? guardianAddr1 : guardianAddr2);
        bool shouldRevert = account.paused() || (nextGuardian == account.guardian());

        vm.prank(ENTRY_POINT);
        try account.proposeGuardianUpdate(nextGuardian) {
            if (shouldRevert) timelockOrPauseViolated = true;
        } catch {
            if (!shouldRevert) timelockOrPauseViolated = true;
        }
    }

    function action_confirmGuardianUpdate() public {
        bool shouldRevert =
            account.paused() ||
            !account.guardianUpdatePending() ||
            block.timestamp < account.guardianUpdateUnlocksAt();

        uint64 beforeEpoch = account.authEpoch();
        vm.prank(ENTRY_POINT);
        try account.confirmGuardianUpdate() {
            if (shouldRevert) timelockOrPauseViolated = true;
            if (account.authEpoch() != beforeEpoch + 1) validationSafetyViolated = true;
        } catch {
            if (!shouldRevert) timelockOrPauseViolated = true;
        }
        _syncMonotonicGhosts();
    }

    function action_cancelGuardianUpdate() public {
        vm.prank(ENTRY_POINT);
        account.cancelGuardianUpdate();
    }

    function action_attemptSelfBrick(uint8 kind, uint256 seed) public {
        bytes32 com = _canonicalCommitment(seed);
        uint256 k = kind % 4;
        vm.prank(ENTRY_POINT);
        if (k == 0) {
            try account.proposeGuardianUpdate(address(account)) {
                selfBrickViolated = true;
            } catch {}
        } else if (k == 1) {
            try account.proposeValidatorUpgrade(IPqValidator(address(account)), com) {
                selfBrickViolated = true;
            } catch {}
        } else if (k == 2) {
            try account.proposeValidatorUpgrade(IPqValidator(ENTRY_POINT), com) {
                selfBrickViolated = true;
            } catch {}
        } else {
            // Non-contract EOA as validator must revert
            try account.proposeValidatorUpgrade(IPqValidator(guardianAddr1), com) {
                selfBrickViolated = true;
            } catch {}
        }
    }

    function action_advanceTime(uint256 dt) public {
        dt = bound(dt, 1, 5 days);
        vm.warp(block.timestamp + dt);
    }
}

/// @title ZkAceAccountV2InvariantTest — Stateful Foundry Invariant Suite for ZkAceAccountV2
contract ZkAceAccountV2InvariantTest is Test {
    ZkAceAccountV2Handler internal handler;

    function setUp() public {
        handler = new ZkAceAccountV2Handler();
        targetContract(address(handler));
    }

    function invariant_v2_nonceAndEpochNeverDecrease() public view {
        assertGe(handler.account().zkNonce(), handler.ghostMaxNonce());
        assertGe(handler.account().authEpoch(), handler.ghostMaxEpoch());
        assertFalse(handler.validationSafetyViolated(), "validation safety violated");
    }

    function invariant_v2_neverSelfBrickedAndCanonicalState() public view {
        ZkAceAccountV2 acct = handler.account();
        address val = address(acct.validator());
        assertTrue(val != address(0), "validator zero");
        assertTrue(val != address(acct), "validator is self");
        assertTrue(val != handler.ENTRY_POINT(), "validator is EntryPoint");
        assertTrue(val.code.length > 0, "validator has no code");
        assertTrue(acct.guardian() != address(acct), "guardian is self");
        assertTrue(acct.idCom() != bytes32(0), "idCom zero");
        assertFalse(handler.selfBrickViolated(), "self-brick guard bypassed");
    }

    function invariant_v2_timelocksStrictlyRespected() public view {
        assertFalse(handler.timelockOrPauseViolated(), "48h timelock or pause confirmation guard violated");
    }

    function invariant_v2_pausedBlocksExecuteBatchAndEip1271() public view {
        assertFalse(handler.pauseExecutionViolated(), "paused guard bypassed on execute/executeBatch/EIP-1271");
    }

    function invariant_v2_postSunsetHarvestedPqSigNeverReplays() public view {
        assertFalse(handler.harvestedReplaySucceeded(), "pre-epoch / post-sunset harvested PQ signature replayed");
    }
}
