// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "forge-std/Test.sol";
import "../src/ZkAceSafeGuard.sol";
import "./ZkAceSafeGuard.t.sol";

/// @title ZkAceSafeGuardHandler — 128,000-Call Stateful Invariant Fuzz Harness for ZkAceSafeGuard
contract ZkAceSafeGuardHandler is Test {
    uint256 internal constant OWNER_A_PK = 0xA11CE;
    uint256 internal constant OWNER_B_PK = 0xB0B;

    ZkAceSafeGuard public guard;
    SafeGuardMockValidator public pqVal;
    FaithfulSafeHarness public safeA;
    FaithfulSafeHarness public safeB;

    bytes32 internal com1 = 0x1111111111111111111111111111111122222222222222222222222222222222;
    bytes32 internal com2 = 0x3333333333333333333333333333333344444444444444444444444444444444;

    uint64 public ghostMaxEpochA;
    uint64 public ghostMaxEpochB;
    bool public unapprovedExecSucceeded;
    bool public badPopSucceeded;
    bool public crossSafeViolation;
    bool public epochMonotonicityViolated;

    constructor() {
        guard = new ZkAceSafeGuard();
        pqVal = new SafeGuardMockValidator();
        safeA = new FaithfulSafeHarness(vm.addr(OWNER_A_PK));
        safeB = new FaithfulSafeHarness(vm.addr(OWNER_B_PK));
        vm.deal(address(safeA), 100 ether);
        vm.deal(address(safeB), 100 ether);

        // Attach ZkAceSafeGuard to both Safes
        _execRaw(safeA, OWNER_A_PK, address(safeA), 0, abi.encodeWithSelector(safeA.setGuard.selector, address(guard)));
        _execRaw(safeB, OWNER_B_PK, address(safeB), 0, abi.encodeWithSelector(safeB.setGuard.selector, address(guard)));
    }

    function _signSafe(FaithfulSafeHarness s, uint256 pk, address to, uint256 val, bytes memory data)
        internal
        view
        returns (bytes32 h, bytes memory sig)
    {
        h = s.getTransactionHash(to, val, data, ISafeMinimal.Operation.Call, 0, 0, 0, address(0), address(0), s.nonce());
        (uint8 v, bytes32 r, bytes32 s_) = vm.sign(pk, h);
        sig = abi.encodePacked(r, s_, v);
    }

    function _execRaw(FaithfulSafeHarness s, uint256 pk, address to, uint256 val, bytes memory data) internal {
        (, bytes memory ec) = _signSafe(s, pk, to, val, data);
        s.execTransaction(to, val, data, ISafeMinimal.Operation.Call, 0, 0, 0, address(0), payable(address(0)), ec);
    }

    function _syncEpochs() internal {
        (, uint64 ea,,) = guard.configs(address(safeA));
        (, uint64 eb,,) = guard.configs(address(safeB));
        if (ea < ghostMaxEpochA || eb < ghostMaxEpochB) epochMonotonicityViolated = true;
        if (ea > ghostMaxEpochA) ghostMaxEpochA = ea;
        if (eb > ghostMaxEpochB) ghostMaxEpochB = eb;
    }

    function action_enableOrRotateA(bool useCom2) public {
        (, uint64 ep, bool active, bytes32 curCom) = guard.configs(address(safeA));
        (, uint64 ebBefore, bool actBBefore, bytes32 comBBefore) = guard.configs(address(safeB));

        bytes32 nextCom = useCom2 ? com2 : com1;
        uint64 nextEp = ep + 1;
        bytes memory popSig = pqVal.sign(nextCom, guard.pqProofOfPossessionMessage(address(safeA), nextEp, pqVal, nextCom), nextEp, block.chainid);
        bytes memory data = abi.encodeWithSelector(guard.enable.selector, pqVal, nextCom, popSig);
        (bytes32 txHash, bytes memory ec) = _signSafe(safeA, OWNER_A_PK, address(guard), 0, data);

        if (active) {
            bytes memory pq = pqVal.sign(curCom, guard.pqSafeApprovalMessage(address(safeA), ep, txHash), ep, block.chainid);
            guard.approveAndExec(safeA, address(guard), 0, data, ISafeMinimal.Operation.Call, 0, 0, 0, address(0), payable(address(0)), ec, pq);
        } else {
            safeA.execTransaction(address(guard), 0, data, ISafeMinimal.Operation.Call, 0, 0, 0, address(0), payable(address(0)), ec);
        }

        (, uint64 ebAfter, bool actBAfter, bytes32 comBAfter) = guard.configs(address(safeB));
        if (ebAfter != ebBefore || actBAfter != actBBefore || comBAfter != comBBefore) {
            crossSafeViolation = true;
        }
        _syncEpochs();
    }

    function action_attemptBadPopA(bytes32 badSigWord) public {
        vm.prank(address(safeA));
        try guard.enable(pqVal, com1, abi.encodePacked(badSigWord)) {
            badPopSucceeded = true;
        } catch {}
        _syncEpochs();
    }

    function action_attemptUnapprovedExecA(address to, uint256 valSeed) public {
        uint256 val = bound(valSeed, 0, 0.01 ether);
        if (
            uint160(to) <= 0xff ||
            to.code.length > 0 ||
            to == address(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D) ||
            to == address(0x4e59b44847b379578588920cA78FbF26c0B4956C) ||
            to == address(0x000000000000000000636F6e736F6c652e6c6f67)
        ) {
            to = address(0xD00D);
        }
        (, uint64 ep, bool active,) = guard.configs(address(safeA));
        (bytes32 txHash, bytes memory ec) = _signSafe(safeA, OWNER_A_PK, to, val, "");
        bool preApproved = active && guard.approvedTxHashes(address(safeA), ep, txHash);

        try safeA.execTransaction(to, val, "", ISafeMinimal.Operation.Call, 0, 0, 0, address(0), payable(address(0)), ec) {
            if (active && !preApproved) {
                unapprovedExecSucceeded = true;
            }
        } catch {
            if (!active || preApproved) {
                // Unexpected revert on benign transfer
                unapprovedExecSucceeded = true;
            }
        }
        _syncEpochs();
    }

    function action_validExecA(uint256 valSeed, bool atomicMode) public {
        uint256 val = bound(valSeed, 0, 0.01 ether);
        (, uint64 ep, bool active, bytes32 curCom) = guard.configs(address(safeA));
        (bytes32 txHash, bytes memory ec) = _signSafe(safeA, OWNER_A_PK, address(0xD00D), val, "");

        if (!active) {
            safeA.execTransaction(address(0xD00D), val, "", ISafeMinimal.Operation.Call, 0, 0, 0, address(0), payable(address(0)), ec);
        } else {
            bytes memory pq = pqVal.sign(curCom, guard.pqSafeApprovalMessage(address(safeA), ep, txHash), ep, block.chainid);
            if (atomicMode) {
                guard.approveAndExec(safeA, address(0xD00D), val, "", ISafeMinimal.Operation.Call, 0, 0, 0, address(0), payable(address(0)), ec, pq);
            } else {
                guard.approveTxHash(address(safeA), txHash, pq);
                safeA.execTransaction(address(0xD00D), val, "", ISafeMinimal.Operation.Call, 0, 0, 0, address(0), payable(address(0)), ec);
            }
        }
        _syncEpochs();
    }

    function action_revokeOrDisableA(bool doDisable) public {
        (, uint64 ep, bool active, bytes32 curCom) = guard.configs(address(safeA));
        bytes memory data = doDisable
            ? abi.encodeWithSelector(guard.disable.selector)
            : abi.encodeWithSelector(guard.revokeApprovals.selector);
        (bytes32 txHash, bytes memory ec) = _signSafe(safeA, OWNER_A_PK, address(guard), 0, data);

        if (active) {
            bytes memory pq = pqVal.sign(curCom, guard.pqSafeApprovalMessage(address(safeA), ep, txHash), ep, block.chainid);
            guard.approveAndExec(safeA, address(guard), 0, data, ISafeMinimal.Operation.Call, 0, 0, 0, address(0), payable(address(0)), ec, pq);
        } else {
            safeA.execTransaction(address(guard), 0, data, ISafeMinimal.Operation.Call, 0, 0, 0, address(0), payable(address(0)), ec);
        }
        _syncEpochs();
    }

    function action_mutateSafeB(bool doEnable) public {
        (, uint64 eaBefore, bool actABefore, bytes32 comABefore) = guard.configs(address(safeA));
        (, uint64 eb, bool actB, bytes32 curComB) = guard.configs(address(safeB));

        bytes memory data;
        if (doEnable) {
            uint64 nextEp = eb + 1;
            bytes memory pop = pqVal.sign(com2, guard.pqProofOfPossessionMessage(address(safeB), nextEp, pqVal, com2), nextEp, block.chainid);
            data = abi.encodeWithSelector(guard.enable.selector, pqVal, com2, pop);
        } else {
            data = abi.encodeWithSelector(guard.disable.selector);
        }

        (bytes32 txHash, bytes memory ec) = _signSafe(safeB, OWNER_B_PK, address(guard), 0, data);
        if (actB) {
            bytes memory pq = pqVal.sign(curComB, guard.pqSafeApprovalMessage(address(safeB), eb, txHash), eb, block.chainid);
            guard.approveAndExec(safeB, address(guard), 0, data, ISafeMinimal.Operation.Call, 0, 0, 0, address(0), payable(address(0)), ec, pq);
        } else {
            safeB.execTransaction(address(guard), 0, data, ISafeMinimal.Operation.Call, 0, 0, 0, address(0), payable(address(0)), ec);
        }

        (, uint64 eaAfter, bool actAAfter, bytes32 comAAfter) = guard.configs(address(safeA));
        if (eaAfter != eaBefore || actAAfter != actABefore || comAAfter != comABefore) {
            crossSafeViolation = true;
        }
        _syncEpochs();
    }
}

contract ZkAceSafeGuardInvariantTest is Test {
    ZkAceSafeGuardHandler internal handler;

    function setUp() public {
        handler = new ZkAceSafeGuardHandler();
        targetContract(address(handler));
    }

    function invariant_safeGuard_neverAllowsUnapprovedWhenActive() public view {
        assertFalse(handler.unapprovedExecSucceeded(), "unapproved execution bypassed active ZkAceSafeGuard");
    }

    function invariant_safeGuard_neverAcceptsInvalidPop() public view {
        assertFalse(handler.badPopSucceeded(), "invalid proof-of-possession enabled guard");
    }

    function invariant_safeGuard_strictCrossSafeIsolation() public view {
        assertFalse(handler.crossSafeViolation(), "cross-Safe state leakage detected");
    }

    function invariant_safeGuard_epochsStrictlyMonotonic() public view {
        assertFalse(handler.epochMonotonicityViolated(), "pqEpoch regressed");
    }
}
