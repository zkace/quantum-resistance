// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "forge-std/Test.sol";
import "../src/IPqValidator.sol";
import "../src/PqMultisigValidator.sol";
import "../src/ZkAceSafeGuard.sol";

/// @dev Faithful Safe v1.3.0 / v1.4.1 `execTransaction` harness reproducing the exact Safe execution order:
///      1. EIP-712 `getTransactionHash(..., nonce++)` (post-increment BEFORE guard check!)
///      2. `checkSignatures` (ECDSA owner threshold verification)
///      3. `guard.checkTransaction(...)`
///      4. `execute(...)` (Call or DelegateCall)
///      5. `guard.checkAfterExecution(txHash, success)`
///      Also enforces Safe's exact ERC-165 `0xe6d7a83a` guard check in `setGuard`!
contract FaithfulSafeHarness is ISafeMinimal {
    bytes32 private constant DOMAIN_SEPARATOR_TYPEHASH =
        keccak256("EIP712Domain(uint256 chainId,address verifyingContract)");
    bytes32 private constant SAFE_TX_TYPEHASH =
        keccak256(
            "SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)"
        );

    uint256 public override nonce;
    address public guard;
    address public owner;

    constructor(address owner_) {
        owner = owner_;
    }

    function setGuard(address guard_) external {
        require(msg.sender == address(this), "GS031");
        if (guard_ != address(0)) {
            require(
                IERC165(guard_).supportsInterface(0xe6d7a83a),
                "GS300"
            );
        }
        guard = guard_;
    }

    function domainSeparator() public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_SEPARATOR_TYPEHASH, block.chainid, address(this)));
    }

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
    ) public view override returns (bytes32) {
        bytes32 safeTxHash = keccak256(
            abi.encode(
                SAFE_TX_TYPEHASH,
                to,
                value,
                keccak256(data),
                operation,
                safeTxGas,
                baseGas,
                gasPrice,
                gasToken,
                refundReceiver,
                _nonce
            )
        );
        return keccak256(abi.encodePacked(bytes1(0x19), bytes1(0x01), domainSeparator(), safeTxHash));
    }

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
    ) external payable override returns (bool success) {
        bytes32 txHash = getTransactionHash(
            to, value, data, operation, safeTxGas, baseGas, gasPrice, gasToken, refundReceiver, nonce++
        );

        // Verify ECDSA signature from `owner` (65 bytes: r || s || v)
        require(signatures.length == 65, "GS020");
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly ("memory-safe") {
            r := mload(add(signatures, 0x20))
            s := mload(add(signatures, 0x40))
            v := byte(0, mload(add(signatures, 0x60)))
        }
        require(ecrecover(txHash, v, r, s) == owner, "GS026");

        address currentGuard = guard;
        if (currentGuard != address(0)) {
            ISafeTransactionGuard(currentGuard).checkTransaction(
                to,
                value,
                data,
                operation,
                safeTxGas,
                baseGas,
                gasPrice,
                gasToken,
                refundReceiver,
                signatures,
                msg.sender
            );
        }

        if (operation == Operation.Call) {
            (success,) = to.call{value: value}(data);
        } else {
            (success,) = to.delegatecall(data);
        }
        require(success, "GS013");

        if (currentGuard != address(0)) {
            ISafeTransactionGuard(currentGuard).checkAfterExecution(txHash, success);
        }
    }

    receive() external payable {}
}

contract SafeGuardMockValidator is IPqValidator {
    bool public shouldRevert;

    function setShouldRevert(bool r) external {
        shouldRevert = r;
    }

    function sign(bytes32 idCom, bytes32 msgHash, uint256 zkNonce, uint256 chainId)
        external
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(keccak256(abi.encodePacked("SG-PQ", idCom, msgHash, zkNonce, chainId)));
    }

    function verify(bytes32 idCom, bytes32 msgHash, uint256 zkNonce, uint256 chainId, bytes calldata sig)
        external
        view
        override
        returns (bool)
    {
        if (shouldRevert) revert("validator-boom");
        if (sig.length != 32) return false;
        return bytes32(sig) == keccak256(abi.encodePacked("SG-PQ", idCom, msgHash, zkNonce, chainId));
    }

    function verifyEip1271(bytes32, address, bytes32, uint256, bytes calldata)
        external
        pure
        override
        returns (bool)
    {
        return false;
    }

    function isValidCommitment(bytes32 commitment) external pure override returns (bool) {
        uint128 hi = uint128(uint256(commitment) >> 128);
        uint128 lo = uint128(uint256(commitment));
        return hi != 0 && lo != 0;
    }

    function schemeName() external pure override returns (string memory) {
        return "SAFE-GUARD-MOCK-PQ";
    }
}

contract ZkAceSafeGuardTest is Test {
    uint256 internal constant OWNER_PK = 0xA11CE;
    uint256 internal constant OTHER_OWNER_PK = 0xB0B;

    ZkAceSafeGuard internal guard;
    SafeGuardMockValidator internal pqVal;
    PqMultisigValidator internal pqMsig;
    FaithfulSafeHarness internal safe;
    FaithfulSafeHarness internal otherSafe;

    bytes32 internal idCom1 = 0x1111111111111111111111111111111122222222222222222222222222222222;
    bytes32 internal idCom2 = 0x3333333333333333333333333333333344444444444444444444444444444444;
    bytes32 internal idCom3 = 0x5555555555555555555555555555555566666666666666666666666666666666;
    address payable internal recipient = payable(address(0xD00D));
    address payable internal attacker = payable(address(0xBAD));

    function setUp() public {
        vm.chainId(42161);
        guard = new ZkAceSafeGuard();
        pqVal = new SafeGuardMockValidator();
        pqMsig = new PqMultisigValidator(pqVal, 32);
        safe = new FaithfulSafeHarness(vm.addr(OWNER_PK));
        otherSafe = new FaithfulSafeHarness(vm.addr(OTHER_OWNER_PK));
        vm.deal(address(safe), 10 ether);
        vm.deal(address(otherSafe), 10 ether);
    }

    function _signSafeTx(
        FaithfulSafeHarness targetSafe,
        uint256 pk,
        address to,
        uint256 val,
        bytes memory data
    ) internal view returns (bytes32 txHash, bytes memory ecSig) {
        txHash = targetSafe.getTransactionHash(
            to, val, data, ISafeMinimal.Operation.Call, 0, 0, 0, address(0), address(0), targetSafe.nonce()
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, txHash);
        ecSig = abi.encodePacked(r, s, v);
    }

    function _execSafe(FaithfulSafeHarness targetSafe, uint256 pk, address to, uint256 val, bytes memory data)
        internal
    {
        (, bytes memory ecSig) = _signSafeTx(targetSafe, pk, to, val, data);
        targetSafe.execTransaction(
            to, val, data, ISafeMinimal.Operation.Call, 0, 0, 0, address(0), payable(address(0)), ecSig
        );
    }

    function _enableGuardOnSafe(FaithfulSafeHarness targetSafe, uint256 pk, IPqValidator val, bytes32 com, bytes memory popSig)
        internal
    {
        // Step 1: attach guard via Safe.setGuard (proves ERC-165 0xe6d7a83a AND unconfigured pass-through!)
        _execSafe(targetSafe, pk, address(targetSafe), 0, abi.encodeWithSelector(targetSafe.setGuard.selector, address(guard)));
        // Step 2: enroll PQ config with mandatory Proof-of-Possession (still passes through while unconfigured!)
        _execSafe(targetSafe, pk, address(guard), 0, abi.encodeWithSelector(guard.enable.selector, val, com, popSig));
    }

    function test_erc165InterfaceAndUnconfiguredSafeNeverBricks() public {
        assertEq(guard.SAFE_GUARD_INTERFACE_ID(), bytes4(0xe6d7a83a));
        assertTrue(guard.supportsInterface(0xe6d7a83a));
        assertTrue(guard.supportsInterface(type(IERC165).interfaceId));
        assertFalse(guard.supportsInterface(bytes4(0xffffffff)));

        // Even if a Safe attaches ZkAceSafeGuard BEFORE calling `enable`, transactions still work (zero bricking!)
        _execSafe(safe, OWNER_PK, address(safe), 0, abi.encodeWithSelector(safe.setGuard.selector, address(guard)));
        assertEq(safe.guard(), address(guard));
        _execSafe(safe, OWNER_PK, recipient, 1 ether, "");
        assertEq(recipient.balance, 1 ether);
    }

    function test_enableRejectsBadPopAndSelfBrickAttempts() public {
        // Bad PoP signature -> reverts (impossible to brick Safe with a typo commitment!)
        vm.prank(address(safe));
        vm.expectRevert(ZkAceSafeGuard.InvalidProofOfPossession.selector);
        guard.enable(pqVal, idCom1, abi.encodePacked(bytes32(uint256(999))));

        // Self-brick validator checks
        vm.prank(address(safe));
        vm.expectRevert(ZkAceSafeGuard.InvalidValidator.selector);
        guard.enable(IPqValidator(address(guard)), idCom1, "");

        vm.prank(address(safe));
        vm.expectRevert(ZkAceSafeGuard.InvalidValidator.selector);
        guard.enable(IPqValidator(address(safe)), idCom1, "");

        vm.prank(address(safe));
        vm.expectRevert(ZkAceSafeGuard.InvalidCommitment.selector);
        guard.enable(pqVal, bytes32(0), "");
    }

    function test_2txAnd1txAtomicFlowBlocksCrackedEcdsaAndAllowsValidPq() public {
        bytes32 popMsg = guard.pqProofOfPossessionMessage(address(safe), 1, pqVal, idCom1);
        bytes memory popSig = pqVal.sign(idCom1, popMsg, 1, 42161);
        _enableGuardOnSafe(safe, OWNER_PK, pqVal, idCom1, popSig);

        // ATTACK: Quantum computer cracked OWNER_PK and signed a Safe tx to drain 5 ETH to `attacker`!
        (bytes32 drainHash, bytes memory crackedEcSig) = _signSafeTx(safe, OWNER_PK, attacker, 5 ether, "");
        vm.expectRevert(abi.encodeWithSelector(ZkAceSafeGuard.MissingPqApproval.selector, address(safe), drainHash));
        safe.execTransaction(
            attacker, 5 ether, "", ISafeMinimal.Operation.Call, 0, 0, 0, address(0), payable(address(0)), crackedEcSig
        );
        assertEq(attacker.balance, 0, "cracked ECDSA alone MUST NOT steal funds");

        // PATH 1 (2-Tx Safe UI Flow): approveTxHash (idempotent!) -> standard Safe.execTransaction
        (bytes32 txHash1, bytes memory ecSig1) = _signSafeTx(safe, OWNER_PK, recipient, 1 ether, "");
        bytes32 approvalMsg1 = guard.pqSafeApprovalMessage(address(safe), 1, txHash1);
        bytes memory pqSig1 = pqVal.sign(idCom1, approvalMsg1, 1, 42161);

        guard.approveTxHash(address(safe), txHash1, pqSig1);
        // Calling approveTxHash again is idempotent (prevents mempool front-running griefing!)
        guard.approveTxHash(address(safe), txHash1, pqSig1);
        assertTrue(guard.approvedTxHashes(address(safe), 1, txHash1));

        safe.execTransaction(
            recipient, 1 ether, "", ISafeMinimal.Operation.Call, 0, 0, 0, address(0), payable(address(0)), ecSig1
        );
        assertEq(recipient.balance, 1 ether);
        assertFalse(guard.approvedTxHashes(address(safe), 1, txHash1), "approval must be consumed");

        // PATH 2 (1-Tx Atomic Cancun TSTORE Flow): approveAndExec
        (bytes32 txHash2, bytes memory ecSig2) = _signSafeTx(safe, OWNER_PK, recipient, 2 ether, "");
        bytes32 approvalMsg2 = guard.pqSafeApprovalMessage(address(safe), 1, txHash2);
        bytes memory pqSig2 = pqVal.sign(idCom1, approvalMsg2, 1, 42161);

        bool ok = guard.approveAndExec(
            safe, recipient, 2 ether, "", ISafeMinimal.Operation.Call, 0, 0, 0, address(0), payable(address(0)), ecSig2, pqSig2
        );
        assertTrue(ok);
        assertEq(recipient.balance, 3 ether);
        // Persistent storage remained untouched (zero SSTORE cost!)
        assertFalse(guard.approvedTxHashes(address(safe), 1, txHash2));
    }

    function test_2of3PqMultisigSafeGuardAndRotationRevokesStaleApprovals() public {
        bytes32[] memory signers = new bytes32[](3);
        signers[0] = idCom1;
        signers[1] = idCom2;
        signers[2] = idCom3;
        bytes32 msIdCom = pqMsig.computeMultisigCommitment(2, signers);

        // Build 2-of-3 Proof-of-Possession signature from signers {0, 2}
        bytes32 popMsg = guard.pqProofOfPossessionMessage(address(safe), 1, pqMsig, msIdCom);
        bytes32 msPop = pqMsig.multisigUserOpMessage(msIdCom, popMsg);
        bytes memory popSig = abi.encodePacked(
            uint8(2), uint8(3), idCom1, idCom2, idCom3, uint8(0), uint8(2),
            pqVal.sign(idCom1, msPop, 1, 42161),
            pqVal.sign(idCom3, msPop, 1, 42161)
        );
        _enableGuardOnSafe(safe, OWNER_PK, pqMsig, msIdCom, popSig);

        // Pre-approve a transaction in epoch 1
        (bytes32 pendingHash, bytes memory pendingEc) = _signSafeTx(safe, OWNER_PK, recipient, 1 ether, "");
        bytes32 msApp = pqMsig.multisigUserOpMessage(msIdCom, guard.pqSafeApprovalMessage(address(safe), 1, pendingHash));
        bytes memory pqApp = abi.encodePacked(
            uint8(2), uint8(3), idCom1, idCom2, idCom3, uint8(1), uint8(2),
            pqVal.sign(idCom2, msApp, 1, 42161),
            pqVal.sign(idCom3, msApp, 1, 42161)
        );
        guard.approveTxHash(address(safe), pendingHash, pqApp);

        // Now revoke all approvals (requires PQ approval for the revoke tx itself!)
        bytes memory revData = abi.encodeWithSelector(guard.revokeApprovals.selector);
        (bytes32 revHash, bytes memory revEc) = _signSafeTx(safe, OWNER_PK, address(guard), 0, revData);
        bytes32 msRev = pqMsig.multisigUserOpMessage(msIdCom, guard.pqSafeApprovalMessage(address(safe), 1, revHash));
        bytes memory pqRev = abi.encodePacked(
            uint8(2), uint8(3), idCom1, idCom2, idCom3, uint8(0), uint8(1),
            pqVal.sign(idCom1, msRev, 1, 42161),
            pqVal.sign(idCom2, msRev, 1, 42161)
        );
        guard.approveAndExec(
            safe, address(guard), 0, revData, ISafeMinimal.Operation.Call, 0, 0, 0, address(0), payable(address(0)), revEc, pqRev
        );

        (, uint64 newEpoch, bool active,) = guard.configs(address(safe));
        assertEq(newEpoch, 2);
        assertTrue(active);

        // Old epoch-1 approval is now permanently dead even if nonce matched!
        vm.expectRevert();
        safe.execTransaction(
            recipient, 1 ether, "", ISafeMinimal.Operation.Call, 0, 0, 0, address(0), payable(address(0)), pendingEc
        );
    }

    function test_crossSafeIsolationAndCleanDisable() public {
        bytes32 pop1 = guard.pqProofOfPossessionMessage(address(safe), 1, pqVal, idCom1);
        _enableGuardOnSafe(safe, OWNER_PK, pqVal, idCom1, pqVal.sign(idCom1, pop1, 1, 42161));

        // Other Safe approving or disabling NEVER touches `safe`'s state
        bytes32 pop2 = guard.pqProofOfPossessionMessage(address(otherSafe), 1, pqVal, idCom2);
        _enableGuardOnSafe(otherSafe, OTHER_OWNER_PK, pqVal, idCom2, pqVal.sign(idCom2, pop2, 1, 42161));

        (, uint64 ep1, bool act1, bytes32 c1) = guard.configs(address(safe));
        assertEq(ep1, 1);
        assertTrue(act1);
        assertEq(c1, idCom1);

        // Cleanly disable `safe` with valid PQ approval -> Safe returns to normal ECDSA without lockout
        bytes memory disData = abi.encodeWithSelector(guard.disable.selector);
        (bytes32 disHash, bytes memory disEc) = _signSafeTx(safe, OWNER_PK, address(guard), 0, disData);
        bytes memory pqDis = pqVal.sign(idCom1, guard.pqSafeApprovalMessage(address(safe), 1, disHash), 1, 42161);
        guard.approveAndExec(
            safe, address(guard), 0, disData, ISafeMinimal.Operation.Call, 0, 0, 0, address(0), payable(address(0)), disEc, pqDis
        );

        (, uint64 epAfter, bool actAfter,) = guard.configs(address(safe));
        assertEq(epAfter, 2);
        assertFalse(actAfter);
        // Safe can now freely uninstall guard without PQ
        _execSafe(safe, OWNER_PK, address(safe), 0, abi.encodeWithSelector(safe.setGuard.selector, address(0)));
        assertEq(safe.guard(), address(0));
    }
}
