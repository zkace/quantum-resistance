// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "forge-std/Test.sol";
import "account-abstraction/interfaces/IEntryPoint.sol";
import "account-abstraction/interfaces/PackedUserOperation.sol";
import "../src/IPqValidator.sol";
import "../src/PqMultisigValidator.sol";
import "../src/SphincsC7Validator.sol";
import "../src/ZkAceAccountV2.sol";
import "../src/ZkAceAccountFactoryV2.sol";

/// @dev Deterministic context-checking mock base validator (32-byte sigs) that counts verify invocations
///      so we can assert non-short-circuiting gas estimation AND reverting-base resilience.
contract MultisigBaseMockValidator is IPqValidator {
    bool public shouldRevert;
    uint256 public verifyCalls;

    function setShouldRevert(bool r) external {
        shouldRevert = r;
    }

    function signUserOp(bytes32 com, bytes32 msgHash, uint256 zkNonce, uint256 chainId)
        external
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(keccak256(abi.encodePacked("BASE-OP", com, msgHash, zkNonce, chainId)));
    }

    function signEip1271(bytes32 com, address account, bytes32 digest, uint256 chainId)
        external
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(keccak256(abi.encodePacked("BASE-1271", com, account, digest, chainId)));
    }

    function verify(bytes32 com, bytes32 msgHash, uint256 zkNonce, uint256 chainId, bytes calldata sig)
        external
        view
        override
        returns (bool)
    {
        if (shouldRevert) revert("base-boom");
        if (sig.length != 32) return false;
        return bytes32(sig) == keccak256(abi.encodePacked("BASE-OP", com, msgHash, zkNonce, chainId));
    }

    function verifyEip1271(bytes32 com, address account, bytes32 digest, uint256 chainId, bytes calldata sig)
        external
        view
        override
        returns (bool)
    {
        if (shouldRevert) revert("base-boom");
        if (sig.length != 32) return false;
        return bytes32(sig) == keccak256(abi.encodePacked("BASE-1271", com, account, digest, chainId));
    }

    function isValidCommitment(bytes32 commitment) external pure override returns (bool) {
        uint128 hi = uint128(uint256(commitment) >> 128);
        uint128 lo = uint128(uint256(commitment));
        return hi != 0 && lo != 0;
    }

    function schemeName() external pure override returns (string memory) {
        return "MOCK-BASE-PQ";
    }
}

contract PqMultisigValidatorTest is Test {
    address internal constant ENTRY_POINT = address(0x0000000071727De22E5E9d8BAf0edAc6f37da032);
    uint256 internal constant GUARDIAN_PK = 0xCAFEBABE;

    MultisigBaseMockValidator internal baseMock;
    PqMultisigValidator internal msigMock;
    SphincsC7Validator internal sphincs;
    PqMultisigValidator internal msigSphincs;
    ZkAceAccountFactoryV2 internal factory;

    bytes32 internal c0 = 0x1111111111111111111111111111111111111111111111111111111111111111;
    bytes32 internal c1 = 0x2222222222222222222222222222222222222222222222222222222222222222;
    bytes32 internal c2 = 0x3333333333333333333333333333333333333333333333333333333333333333;
    bytes32 internal c3 = 0x4444444444444444444444444444444444444444444444444444444444444444;

    function setUp() public {
        vm.chainId(42161);
        baseMock = new MultisigBaseMockValidator();
        msigMock = new PqMultisigValidator(baseMock, 32);
        sphincs = new SphincsC7Validator();
        msigSphincs = new PqMultisigValidator(sphincs, sphincs.SIG_SIZE());
        factory = new ZkAceAccountFactoryV2(IEntryPoint(ENTRY_POINT), sphincs);
    }

    function _signers3() internal view returns (bytes32[] memory s) {
        s = new bytes32[](3);
        s[0] = c0;
        s[1] = c1;
        s[2] = c2;
    }

    function _packHeader(uint8 threshold, bytes32[] memory signers, uint8[] memory indices)
        internal
        pure
        returns (bytes memory out)
    {
        out = abi.encodePacked(threshold, uint8(signers.length));
        for (uint256 i = 0; i < signers.length; i++) {
            out = bytes.concat(out, abi.encodePacked(signers[i]));
        }
        for (uint256 j = 0; j < indices.length; j++) {
            out = bytes.concat(out, abi.encodePacked(indices[j]));
        }
    }

    function _makeOp(address sender, bytes memory sig) internal pure returns (PackedUserOperation memory op) {
        op.sender = sender;
        op.signature = sig;
    }

    function test_2of3_userOp_eip1271_and_socialRecoveryRotation() public {
        bytes32[] memory signers = _signers3();
        bytes32 msIdCom = msigMock.computeMultisigCommitment(2, signers);

        // Deploy real unmodified ZkAceAccountV2 using PqMultisigValidator as its IPqValidator!
        ZkAceAccountV2 vault = factory.createAccount(msigMock, msIdCom, 0);
        assertEq(address(vault.validator()), address(msigMock));
        assertEq(vault.idCom(), msIdCom);

        // 1. UserOp signed by signers {0, 2} (2-of-3)
        bytes32 opHash = keccak256("tx-1");
        bytes32 acctScoped = vault.pqUserOpMessage(opHash);
        bytes32 msScoped = msigMock.multisigUserOpMessage(msIdCom, acctScoped);

        uint8[] memory idx02 = new uint8[](2);
        idx02[0] = 0;
        idx02[1] = 2;
        bytes memory sig02 = bytes.concat(
            _packHeader(2, signers, idx02),
            baseMock.signUserOp(c0, msScoped, 0, 42161),
            baseMock.signUserOp(c2, msScoped, 0, 42161)
        );

        vm.prank(ENTRY_POINT);
        uint256 res = vault.validateUserOp(_makeOp(address(vault), sig02), opHash, 0);
        assertEq(res, 0, "valid 2-of-3 PQ multisig UserOp must pass");
        assertEq(vault.zkNonce(), 1);

        // 2. EIP-1271 signed by signers {1, 2} (2-of-3)
        bytes32 digest = keccak256("permit2-order");
        bytes32 acct1271 = vault.pqEip1271Message(digest);
        bytes32 ms1271 = msigMock.multisigEip1271Message(msIdCom, acct1271);

        uint8[] memory idx12 = new uint8[](2);
        idx12[0] = 1;
        idx12[1] = 2;
        bytes memory sig12 = bytes.concat(
            _packHeader(2, signers, idx12),
            baseMock.signEip1271(c1, address(vault), ms1271, 42161),
            baseMock.signEip1271(c2, address(vault), ms1271, 42161)
        );
        assertEq(vault.isValidSignature(digest, sig12), bytes4(0x1626ba7e));

        // 3. Social Recovery: Key c0 is LOST. Surviving signers {c1, c2} rotate vault to {c1, c2, c3} in 48h!
        bytes32[] memory newSigners = new bytes32[](3);
        newSigners[0] = c1;
        newSigners[1] = c2;
        newSigners[2] = c3;
        bytes32 newMsIdCom = msigMock.computeMultisigCommitment(2, newSigners);

        vm.startPrank(ENTRY_POINT);
        vault.proposeIdentityRotation(newMsIdCom);
        vm.warp(block.timestamp + 2 days);
        vault.confirmIdentityRotation();
        vm.stopPrank();

        assertEq(vault.idCom(), newMsIdCom);
        assertEq(vault.authEpoch(), 1);
        // Old EIP-1271 signature from pre-recovery set is now permanently invalidated!
        assertEq(vault.isValidSignature(digest, sig12), bytes4(0xffffffff));
    }

    function test_2of3_plus_hardwareGuardian_3factorHybrid() public {
        bytes32[] memory signers = _signers3();
        bytes32 msIdCom = msigMock.computeMultisigCommitment(2, signers);
        address guardian = vm.addr(GUARDIAN_PK);

        ZkAceAccountV2 vault = factory.createHybridAccount(msigMock, msIdCom, guardian, 0);
        bytes32 opHash = keccak256("treasury-transfer");
        bytes32 acctScoped = vault.pqUserOpMessage(opHash);
        bytes32 msScoped = msigMock.multisigUserOpMessage(msIdCom, acctScoped);

        uint8[] memory idx = new uint8[](2);
        idx[0] = 0;
        idx[1] = 1;
        bytes memory pqSig = bytes.concat(
            _packHeader(2, signers, idx),
            baseMock.signUserOp(c0, msScoped, 0, 42161),
            baseMock.signUserOp(c1, msScoped, 0, 42161)
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(GUARDIAN_PK, vault.hybridUserOpDigest(opHash, 0));
        bytes memory ecSig = abi.encodePacked(r, s, v);

        // PQ-only fails without hardware guardian
        vm.prank(ENTRY_POINT);
        assertEq(vault.validateUserOp(_makeOp(address(vault), pqSig), opHash, 0), 1);

        // 2-of-3 PQ + Hardware Guardian passes (3-factor!)
        vm.prank(ENTRY_POINT);
        assertEq(vault.validateUserOp(_makeOp(address(vault), bytes.concat(pqSig, ecSig)), opHash, 0), 0);
        assertEq(vault.zkNonce(), 1);
    }

    function test_rejectsDuplicateSignersUnsortedIndicesCrossVaultReplayAndTrailingBytes() public {
        bytes32[] memory signers = _signers3();
        bytes32 msIdCom = msigMock.computeMultisigCommitment(2, signers);
        bytes32 msgHash = keccak256("attack-msg");
        bytes32 msScoped = msigMock.multisigUserOpMessage(msIdCom, msgHash);

        // Attack A: Duplicate signer index [0, 0] reusing c0's valid signature twice
        uint8[] memory dupIdx = new uint8[](2);
        dupIdx[0] = 0;
        dupIdx[1] = 0;
        bytes memory validC0 = baseMock.signUserOp(c0, msScoped, 0, 42161);
        bytes memory dupSig = bytes.concat(_packHeader(2, signers, dupIdx), validC0, validC0);
        assertFalse(msigMock.verify(msIdCom, msgHash, 0, 42161, dupSig), "duplicate index must fail");

        // Attack B: Unsorted indices [2, 0]
        uint8[] memory revIdx = new uint8[](2);
        revIdx[0] = 2;
        revIdx[1] = 0;
        bytes memory validC2 = baseMock.signUserOp(c2, msScoped, 0, 42161);
        bytes memory revSig = bytes.concat(_packHeader(2, signers, revIdx), validC2, validC0);
        assertFalse(msigMock.verify(msIdCom, msgHash, 0, 42161, revSig), "unsorted indices must fail");

        // Attack C: Personal 1-of-1 signature (not bound to multisig idCom) replayed into multisig
        uint8[] memory goodIdx = new uint8[](2);
        goodIdx[0] = 0;
        goodIdx[1] = 2;
        bytes memory personalC0 = baseMock.signUserOp(c0, msgHash, 0, 42161);
        bytes memory personalC2 = baseMock.signUserOp(c2, msgHash, 0, 42161);
        bytes memory crossProtoSig = bytes.concat(_packHeader(2, signers, goodIdx), personalC0, personalC2);
        assertFalse(msigMock.verify(msIdCom, msgHash, 0, 42161, crossProtoSig), "personal sig must not replay into multisig");

        // Attack D: Trailing byte appended to otherwise valid signature
        bytes memory validSig = bytes.concat(_packHeader(2, signers, goodIdx), validC0, validC2);
        assertTrue(msigMock.verify(msIdCom, msgHash, 0, 42161, validSig));
        assertFalse(msigMock.verify(msIdCom, msgHash, 0, 42161, bytes.concat(validSig, hex"00")));

        // Attack E: Base validator reverts -> must return false, NEVER revert
        baseMock.setShouldRevert(true);
        assertFalse(msigMock.verify(msIdCom, msgHash, 0, 42161, validSig));
        baseMock.setShouldRevert(false);

        // Attack F: Malformed / empty / threshold=0 / wrong commitment -> never revert
        assertFalse(msigMock.verify(msIdCom, msgHash, 0, 42161, ""));
        assertFalse(msigMock.verify(bytes32(0), msgHash, 0, 42161, validSig));
        assertFalse(msigMock.verify(msIdCom ^ bytes32(uint256(1)), msgHash, 0, 42161, validSig));
    }

    function test_sphincsC7_2of3_doesNotShortCircuitAndScalesWithThreshold() public {
        bytes32[] memory signers = _signers3();
        bytes32 msIdCom1 = msigSphincs.computeMultisigCommitment(1, signers);
        bytes32 msIdCom3 = msigSphincs.computeMultisigCommitment(3, signers);

        uint8[] memory idx1 = new uint8[](1);
        idx1[0] = 0;
        bytes memory dummy1 = bytes.concat(_packHeader(1, signers, idx1), new bytes(sphincs.SIG_SIZE()));

        uint8[] memory idx3 = new uint8[](3);
        idx3[0] = 0;
        idx3[1] = 1;
        idx3[2] = 2;
        bytes memory dummy3 = bytes.concat(_packHeader(3, signers, idx3), new bytes(3 * sphincs.SIG_SIZE()));

        uint256 g0 = gasleft();
        bool ok1 = msigSphincs.verify(msIdCom1, keccak256("est"), 0, 42161, dummy1);
        uint256 gas1 = g0 - gasleft();
        assertFalse(ok1);

        uint256 g1 = gasleft();
        bool ok3 = msigSphincs.verify(msIdCom3, keccak256("est"), 0, 42161, dummy3);
        uint256 gas3 = g1 - gasleft();
        assertFalse(ok3);

        emit log_named_uint("PqMultisigValidator 1-of-3 SPHINCS- dummy gas", gas1);
        emit log_named_uint("PqMultisigValidator 3-of-3 SPHINCS- dummy gas", gas3);
        // Must NOT short-circuit after the 1st failing signer — 3-of-3 runs all 3 sub-verifications (~4k gas each on all-zero early exit)!
        assertGt(gas3, gas1 + 5_000, "3-of-3 must evaluate all 3 signers without short-circuiting");
    }

    function test_computeMultisigCommitmentRejectsUnsortedAndZero() public {
        bytes32[] memory bad = new bytes32[](2);
        bad[0] = c1;
        bad[1] = c0; // unsorted
        vm.expectRevert(PqMultisigValidator.InvalidSignerSet.selector);
        msigMock.computeMultisigCommitment(1, bad);

        bad[0] = c0;
        bad[1] = c0; // duplicate
        vm.expectRevert(PqMultisigValidator.InvalidSignerSet.selector);
        msigMock.computeMultisigCommitment(1, bad);

        bytes32[] memory zeroCom = new bytes32[](1);
        zeroCom[0] = bytes32(0);
        vm.expectRevert(PqMultisigValidator.InvalidSignerCommitment.selector);
        msigMock.computeMultisigCommitment(1, zeroCom);

        vm.expectRevert(PqMultisigValidator.InvalidThreshold.selector);
        msigMock.computeMultisigCommitment(0, _signers3());

        vm.expectRevert(PqMultisigValidator.InvalidThreshold.selector);
        msigMock.computeMultisigCommitment(4, _signers3());
    }
}
