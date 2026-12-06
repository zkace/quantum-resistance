// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "forge-std/Test.sol";
import "../src/SphincsC7Validator.sol";
import "../src/ZkAceAccountV2.sol";
import "../src/ZkAceAccountFactoryV2.sol";
import "account-abstraction/interfaces/IEntryPoint.sol";
import "account-abstraction/interfaces/PackedUserOperation.sol";

contract MockSecondValidator is IPqValidator {
    bool public accept = true;

    function setAccept(bool v) external {
        accept = v;
    }

    function verify(bytes32, bytes32, uint256, uint256, bytes calldata sig) external view override returns (bool) {
        return accept && sig.length == 4 && bytes4(sig) == bytes4(0x11223344);
    }

    function verifyEip1271(bytes32, address, bytes32, uint256, bytes calldata sig)
        external
        view
        override
        returns (bool)
    {
        return accept && sig.length == 4 && bytes4(sig) == bytes4(0x55667788);
    }

    function isValidCommitment(bytes32 commitment) external pure override returns (bool) {
        return commitment != bytes32(0);
    }

    function schemeName() external pure override returns (string memory) {
        return "MOCK-FUTURE-PQ-PRECOMPILE";
    }
}

/// @dev Deterministic context-checking PQ validator for testing AccountV2's
///      `pqUserOpMessage(address, guardian, authEpoch, userOpHash)` and
///      `pqEip1271Message(guardian, authEpoch, hash)` cryptographic bindings.
contract ContextBoundMockValidator is IPqValidator {
    function signUserOp(bytes32 idCom, bytes32 scopedMsg, uint256 zkNonce, uint256 chainId)
        external
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(keccak256(abi.encodePacked("MOCK-PQ-OP", idCom, scopedMsg, zkNonce, chainId)));
    }

    function signEip1271(bytes32 idCom, address account, bytes32 scopedDigest, uint256 chainId)
        external
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(keccak256(abi.encodePacked("MOCK-PQ-1271", idCom, account, scopedDigest, chainId)));
    }

    function verify(bytes32 idCom, bytes32 messageHash, uint256 zkNonce, uint256 chainId, bytes calldata sig)
        external
        pure
        override
        returns (bool)
    {
        if (sig.length != 32) return false;
        bytes32 expected = keccak256(abi.encodePacked("MOCK-PQ-OP", idCom, messageHash, zkNonce, chainId));
        return bytes32(sig) == expected;
    }

    function verifyEip1271(bytes32 idCom, address account, bytes32 digest, uint256 chainId, bytes calldata sig)
        external
        pure
        override
        returns (bool)
    {
        if (sig.length != 32) return false;
        bytes32 expected = keccak256(abi.encodePacked("MOCK-PQ-1271", idCom, account, digest, chainId));
        return bytes32(sig) == expected;
    }

    function isValidCommitment(bytes32 commitment) external pure override returns (bool) {
        return commitment != bytes32(0);
    }

    function schemeName() external pure override returns (string memory) {
        return "CONTEXT-BOUND-MOCK-PQ";
    }
}

contract SphincsAndAccountV2Test is Test {
    SphincsC7Validator validator;
    ContextBoundMockValidator ctxValidator;
    ZkAceAccountFactoryV2 factory;
    ZkAceAccountV2 account;
    ZkAceAccountV2 ctxAccount;
    IEntryPoint entryPoint;

    bytes32 commitment;
    bytes sigNonce0;
    bytes sigNonce1;
    bytes sigEip1271;
    bytes sigBaseNonce0;
    bytes sigRawOracle;

    bytes32 constant OP_HASH_0 = bytes32(uint256(0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA));
    bytes32 constant OP_HASH_1 = bytes32(uint256(0xBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB));
    bytes32 constant DIGEST_1271 = bytes32(uint256(0xCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC));
    bytes32 constant OP_HASH_BASE = bytes32(uint256(0xDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD));

    address payable recipientA = payable(address(0xA11CE));
    address payable recipientB = payable(address(0xB0B));

    function setUp() public {
        vm.chainId(42161);
        validator = new SphincsC7Validator();
        ctxValidator = new ContextBoundMockValidator();
        entryPoint = IEntryPoint(address(0x0000000071727De22E5E9d8BAf0edAc6f37da032));
        factory = new ZkAceAccountFactoryV2(entryPoint, validator);

        commitment = bytes32(vm.parseBytes(vm.readFile("contracts/test/fixtures/sphincs/commitment.hex")));
        sigNonce0 = vm.parseBytes(vm.readFile("contracts/test/fixtures/sphincs/sig_nonce0.hex"));
        sigNonce1 = vm.parseBytes(vm.readFile("contracts/test/fixtures/sphincs/sig_nonce1.hex"));
        sigEip1271 = vm.parseBytes(vm.readFile("contracts/test/fixtures/sphincs/sig_eip1271.hex"));
        sigBaseNonce0 = vm.parseBytes(vm.readFile("contracts/test/fixtures/sphincs/sig_base_nonce0.hex"));
        sigRawOracle = vm.parseBytes(vm.readFile("contracts/test/fixtures/sphincs/sig_raw_oracle.hex"));

        account = factory.createDefaultAccount(commitment, 0);
        ctxAccount = factory.createAccount(ctxValidator, commitment, 0);
        vm.deal(address(account), 1 ether);
        vm.deal(address(ctxAccount), 1 ether);
    }

    function _makeOpFor(ZkAceAccountV2 acct, bytes memory sig) internal pure returns (PackedUserOperation memory op) {
        op.sender = address(acct);
        op.signature = sig;
    }

    function _makeOp(bytes memory sig) internal view returns (PackedUserOperation memory op) {
        return _makeOpFor(ctxAccount, sig);
    }

    // ─── Cross-Language Rust <-> Solidity Verification & Gas Benchmark ───

    function test_sphincsC7_verifiesRustSignatureAndMeasuresGas() public {
        bytes memory sig = sigNonce0;
        uint256 g0 = gasleft();
        bool ok = validator.verify(commitment, OP_HASH_0, 0, 42161, sig);
        uint256 gasUsed = g0 - gasleft();
        emit log_named_uint("SphincsC7Validator.verify gas", gasUsed);
        assertTrue(ok, "Rust-generated SPHINCS- C7 signature must verify in Solidity");
        assertLt(gasUsed, 110_000, "SPHINCS- C7 verify must stay under 110k gas");
    }

    function test_sphincsC7_rejectsTamperDomainNonceAndMalformedWithoutReverting() public view {
        // Wrong nonce
        assertFalse(validator.verify(commitment, OP_HASH_0, 1, 42161, sigNonce0));
        // Wrong chain
        assertFalse(validator.verify(commitment, OP_HASH_0, 0, 8453, sigNonce0));
        // Wrong hash
        assertFalse(validator.verify(commitment, OP_HASH_1, 0, 42161, sigNonce0));
        // Wrong commitment
        assertFalse(validator.verify(commitment ^ bytes32(uint256(1)), OP_HASH_0, 0, 42161, sigNonce0));
        // Malformed lengths return false (never revert!)
        assertFalse(validator.verify(commitment, OP_HASH_0, 0, 42161, ""));
        assertFalse(validator.verify(commitment, OP_HASH_0, 0, 42161, hex"deadbeef"));
        // Zero commitment returns false (never reverts!)
        assertFalse(validator.verify(bytes32(0), OP_HASH_0, 0, 42161, sigNonce0));

        // Tamper every critical section of signature
        uint256[6] memory spots = [uint256(0), 16, 144, 1936, 2624, 3703];
        for (uint256 i = 0; i < spots.length; i++) {
            bytes memory bad = new bytes(sigNonce0.length);
            for (uint256 j = 0; j < sigNonce0.length; j++) bad[j] = sigNonce0[j];
            bad[spots[i]] = bytes1(uint8(bad[spots[i]]) ^ 0x01);
            assertFalse(validator.verify(commitment, OP_HASH_0, 0, 42161, bad));
        }
    }

    function test_sphincsC7_crossChainSameCommitmentDifferentDomain() public view {
        // Same commitment verifies on Base (chain 8453) with Base signature, fails on Arbitrum
        assertTrue(validator.verify(commitment, OP_HASH_BASE, 0, 8453, sigBaseNonce0));
        assertFalse(validator.verify(commitment, OP_HASH_BASE, 0, 42161, sigBaseNonce0));
    }

    function test_sphincsC7_eip1271DomainSeparation() public view {
        address targetAccount = address(0x1111111111111111111111111111111111111111);
        assertTrue(validator.verifyEip1271(commitment, targetAccount, DIGEST_1271, 42161, sigEip1271));
        // Cannot replay EIP-1271 sig on different account or as UserOp
        assertFalse(validator.verifyEip1271(commitment, address(0x2222), DIGEST_1271, 42161, sigEip1271));
        assertFalse(validator.verify(commitment, DIGEST_1271, 0, 42161, sigEip1271));
    }

    // ─── ERC-4337 Account & Factory v2 Behavior ───

    function test_factoryIdempotentOnAlreadyDeployed() public {
        address predicted = factory.getDefaultAddress(commitment, 0);
        assertEq(predicted, address(account));
        // Second call returns existing account instead of reverting (prevents AA13 front-run DoS)
        ZkAceAccountV2 same = factory.createDefaultAccount(commitment, 0);
        assertEq(address(same), address(account));
    }

    function test_accountValidatesSequentialOpsAndReturnsSigFailOnDummy() public {
        // Dummy signature MUST return SIG_VALIDATION_FAILED (1), NOT revert!
        PackedUserOperation memory dummyOp = _makeOpFor(account, hex"deadbeef");
        vm.prank(address(entryPoint));
        uint256 dummyRes = account.validateUserOp(dummyOp, OP_HASH_0, 0);
        assertEq(dummyRes, 1, "Dummy sig must return SIG_VALIDATION_FAILED (1) for gas estimation");
        assertEq(account.zkNonce(), 0, "Failed validation must not increment zkNonce");

        // Tx 0 bound to account-scoped pqUserOpMessage(OP_HASH_0)
        bytes memory pq0 = ctxValidator.signUserOp(commitment, ctxAccount.pqUserOpMessage(OP_HASH_0), 0, 42161);
        vm.prank(address(entryPoint));
        uint256 res0 = ctxAccount.validateUserOp(_makeOp(pq0), OP_HASH_0, 0);
        assertEq(res0, 0);
        assertEq(ctxAccount.zkNonce(), 1);

        vm.prank(address(entryPoint));
        ctxAccount.execute(recipientA, 0.05 ether, "");
        assertEq(recipientA.balance, 0.05 ether);

        // Replay of Tx 0 returns SIG_VALIDATION_FAILED (1)
        vm.prank(address(entryPoint));
        assertEq(ctxAccount.validateUserOp(_makeOp(pq0), OP_HASH_0, 0), 1);
        assertEq(ctxAccount.zkNonce(), 1);

        // Tx 1
        bytes memory pq1 = ctxValidator.signUserOp(commitment, ctxAccount.pqUserOpMessage(OP_HASH_1), 1, 42161);
        vm.prank(address(entryPoint));
        assertEq(ctxAccount.validateUserOp(_makeOp(pq1), OP_HASH_1, 0), 0);
        assertEq(ctxAccount.zkNonce(), 2);

        vm.prank(address(entryPoint));
        ctxAccount.execute(recipientB, 0.1 ether, "");
        assertEq(recipientB.balance, 0.1 ether);
    }

    function test_pauseBlocksExecuteAllowsUnpauseAndCancel() public {
        bytes32 newCom = keccak256("new-commitment");
        vm.prank(address(entryPoint));
        account.proposeIdentityRotation(newCom);

        vm.prank(address(entryPoint));
        account.setPaused(true);
        assertTrue(account.paused());

        // Execute blocked while paused
        vm.prank(address(entryPoint));
        vm.expectRevert(ZkAceAccountV2.AccountPaused.selector);
        account.execute(recipientA, 1 wei, "");

        // Cancel rotation STILL allowed while paused!
        vm.prank(address(entryPoint));
        account.cancelIdentityRotation();
        assertEq(account.pendingIdCom(), bytes32(0));

        // Unpause STILL allowed while paused!
        vm.prank(address(entryPoint));
        account.setPaused(false);
        assertFalse(account.paused());
    }

    function test_timelockedValidatorUpgradePreservesAddressAndNonce() public {
        // Advance nonce first
        bytes memory pq0 = ctxValidator.signUserOp(commitment, ctxAccount.pqUserOpMessage(OP_HASH_0), 0, 42161);
        vm.prank(address(entryPoint));
        assertEq(ctxAccount.validateUserOp(_makeOp(pq0), OP_HASH_0, 0), 0);
        assertEq(ctxAccount.zkNonce(), 1);
        assertEq(ctxAccount.authEpoch(), 0);

        MockSecondValidator futurePrecompile = new MockSecondValidator();
        bytes32 newIdCom = keccak256("future-precompile-pubkey");

        vm.prank(address(entryPoint));
        ctxAccount.proposeValidatorUpgrade(futurePrecompile, newIdCom);

        // Cannot confirm early
        vm.prank(address(entryPoint));
        vm.expectRevert();
        ctxAccount.confirmValidatorUpgrade();

        // Warp past 48h timelock
        vm.warp(block.timestamp + 2 days + 1);

        vm.prank(address(entryPoint));
        ctxAccount.confirmValidatorUpgrade();

        assertEq(address(ctxAccount.validator()), address(futurePrecompile));
        assertEq(ctxAccount.idCom(), newIdCom);
        assertEq(ctxAccount.zkNonce(), 1, "zkNonce must stay monotonic across validator upgrades");
        assertEq(ctxAccount.authEpoch(), 1, "authEpoch must increment on validator upgrade");

        // Now validates under new validator at the EXACT same vault address!
        vm.prank(address(entryPoint));
        assertEq(ctxAccount.validateUserOp(_makeOp(hex"11223344"), OP_HASH_1, 0), 0);
        assertEq(ctxAccount.zkNonce(), 2);
    }

    function test_rejectsInvalidCommitmentOnRotateAndUpgrade() public {
        vm.prank(address(entryPoint));
        vm.expectRevert(ZkAceAccountV2.InvalidCommitment.selector);
        account.proposeIdentityRotation(bytes32(0));

        // Half-zero commitment (pkRoot == 0) rejected by SphincsC7Validator.isValidCommitment
        bytes32 halfZero = bytes32(uint256(0x11111111111111111111111111111111) << 128);
        vm.prank(address(entryPoint));
        vm.expectRevert(ZkAceAccountV2.InvalidCommitment.selector);
        account.proposeIdentityRotation(halfZero);
    }

    function test_erc7913SignatureVerifierComplianceAndCrossProtocolSeparation() public {
        bytes memory key = abi.encodePacked(commitment);
        bytes32 domainMsg = keccak256(
            abi.encodePacked("ZK-ACE:SPHINCS-C7:v2", uint256(42161), uint256(0), OP_HASH_0)
        );

        // 1. Raw/ERC-7913 signature verifies cleanly under ERC-7913 (HMSG_DOMAIN_RAW = 0xFF..FF)
        uint256 g0 = gasleft();
        bytes4 magic = validator.verify(key, domainMsg, sigRawOracle);
        uint256 gUsed = g0 - gasleft();
        emit log_named_uint("ERC-7913 SphincsC7Validator.verify gas", gUsed);

        assertEq(magic, bytes4(0x024ad318), "ERC-7913 valid raw sig must return 0x024ad318");
        assertEq(validator.verify(key, OP_HASH_0, sigRawOracle), bytes4(0xffffffff), "wrong digest must return 0xffffffff");
        assertEq(validator.verify(hex"1234", domainMsg, sigRawOracle), bytes4(0xffffffff), "bad key len must return 0xffffffff");
        assertEq(validator.verify(key, domainMsg, hex"deadbeef"), bytes4(0xffffffff), "bad sig len must return 0xffffffff");

        // 2. CRITICAL CROSS-PROTOCOL SEPARATION:
        //    - A raw/ERC-7913 oracle signature over exact `domainMsg` MUST FAIL as a ZK-ACE UserOp!
        assertFalse(
            validator.verify(commitment, OP_HASH_0, 0, 42161, sigRawOracle),
            "ERC-7913 raw signature MUST NOT replay as a ZK-ACE UserOp signature"
        );
        //    - A ZK-ACE UserOp signature MUST FAIL as an ERC-7913 raw signature!
        assertEq(
            validator.verify(key, domainMsg, sigNonce0),
            bytes4(0xffffffff),
            "ZK-ACE UserOp signature MUST NOT replay as an ERC-7913 signature"
        );
    }

    function _signEcdsa(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function test_hybrid2of2RequiresBothPqAndEcdsaSigs() public {
        uint256 guardianPk = 0xA11CE;
        uint256 attackerPk = 0xBAD01;
        address guardianAddr = vm.addr(guardianPk);

        ZkAceAccountV2 hybrid = factory.createHybridAccount(ctxValidator, commitment, guardianAddr, 0);
        assertEq(hybrid.guardian(), guardianAddr);
        assertEq(factory.getHybridAddress(ctxValidator, commitment, guardianAddr, 0), address(hybrid));

        bytes memory pq0 = ctxValidator.signUserOp(commitment, hybrid.pqUserOpMessage(OP_HASH_0), 0, 42161);
        bytes32 ecDigest0 = hybrid.hybridUserOpDigest(OP_HASH_0, 0);
        bytes memory validEc0 = _signEcdsa(guardianPk, ecDigest0);
        bytes memory attackerEc0 = _signEcdsa(attackerPk, ecDigest0);

        // Old EIP-191 personal_sign digest MUST be rejected now that EIP-712 is enforced!
        bytes32 legacyPersonalSignDigest = MessageHashUtils.toEthSignedMessageHash(
            keccak256(abi.encodePacked("ZK-ACE:HYBRID-USEROP:v2", block.chainid, address(hybrid), uint256(0), OP_HASH_0))
        );
        bytes memory legacyEc0 = _signEcdsa(guardianPk, legacyPersonalSignDigest);

        // 1. Short / malformed sig (<= 65B) must fail cleanly without reverting
        vm.prank(address(entryPoint));
        assertEq(hybrid.validateUserOp(_makeOpFor(hybrid, validEc0), OP_HASH_0, 0), 1);
        assertEq(hybrid.zkNonce(), 0);

        // 2. Valid PQ sig alone (no ECDSA suffix) -> rejected
        vm.prank(address(entryPoint));
        assertEq(hybrid.validateUserOp(_makeOpFor(hybrid, pq0), OP_HASH_0, 0), 1);
        assertEq(hybrid.zkNonce(), 0);

        // 3. Valid PQ sig + legacy EIP-191 personal_sign sig -> rejected (EIP-712 required)
        vm.prank(address(entryPoint));
        assertEq(hybrid.validateUserOp(_makeOpFor(hybrid, bytes.concat(pq0, legacyEc0)), OP_HASH_0, 0), 1);
        assertEq(hybrid.zkNonce(), 0);

        // 4. Valid PQ sig + attacker ECDSA sig -> rejected (protects against browser/PQ compromise)
        vm.prank(address(entryPoint));
        assertEq(hybrid.validateUserOp(_makeOpFor(hybrid, bytes.concat(pq0, attackerEc0)), OP_HASH_0, 0), 1);
        assertEq(hybrid.zkNonce(), 0);

        // 5. Tampered PQ sig + valid guardian ECDSA sig -> rejected (protects against Shor breaking ECDSA)
        bytes memory badPq = bytes.concat(pq0);
        badPq[0] ^= 0x01;
        vm.prank(address(entryPoint));
        assertEq(hybrid.validateUserOp(_makeOpFor(hybrid, bytes.concat(badPq, validEc0)), OP_HASH_0, 0), 1);
        assertEq(hybrid.zkNonce(), 0);

        // 6. Malleable high-s ECDSA sig -> rejected by OZ ECDSA.tryRecoverCalldata
        (uint8 v0, bytes32 r0, bytes32 s0) = vm.sign(guardianPk, ecDigest0);
        uint256 secpN = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        bytes32 highS = bytes32(secpN - uint256(s0));
        uint8 flippedV = v0 == 27 ? 28 : 27;
        bytes memory malleableEc = abi.encodePacked(r0, highS, flippedV);
        vm.prank(address(entryPoint));
        assertEq(hybrid.validateUserOp(_makeOpFor(hybrid, bytes.concat(pq0, malleableEc)), OP_HASH_0, 0), 1);
        assertEq(hybrid.zkNonce(), 0);

        // 7. BOTH valid PQ + valid EIP-712 guardian ECDSA -> ACCEPTED and advances nonce!
        vm.prank(address(entryPoint));
        assertEq(hybrid.validateUserOp(_makeOpFor(hybrid, bytes.concat(pq0, validEc0)), OP_HASH_0, 0), 0);
        assertEq(hybrid.zkNonce(), 1);
    }

    function test_timelockedGuardianEnableCancelQuantumSunsetAndReplayImmunity() public {
        uint256 guardianPk = 0xB0B;
        address guardianAddr = vm.addr(guardianPk);

        // Start in Pure PQ mode (guardian == address(0), authEpoch == 0)
        assertEq(ctxAccount.guardian(), address(0));
        assertEq(ctxAccount.authEpoch(), 0);

        // Same guardian rejected
        vm.prank(address(entryPoint));
        vm.expectRevert(ZkAceAccountV2.SameGuardian.selector);
        ctxAccount.proposeGuardianUpdate(address(0));

        // Self-guardian brick rejected
        vm.prank(address(entryPoint));
        vm.expectRevert(ZkAceAccountV2.InvalidGuardian.selector);
        ctxAccount.proposeGuardianUpdate(address(ctxAccount));

        // Propose enabling 2-of-2 guardian
        vm.prank(address(entryPoint));
        ctxAccount.proposeGuardianUpdate(guardianAddr);
        assertTrue(ctxAccount.guardianUpdatePending());
        assertEq(ctxAccount.pendingGuardian(), guardianAddr);

        // Early confirm reverts
        vm.prank(address(entryPoint));
        vm.expectRevert();
        ctxAccount.confirmGuardianUpdate();

        // Pause -> confirm reverts, cancel succeeds while paused!
        vm.prank(address(entryPoint));
        ctxAccount.setPaused(true);
        skip(2 days + 1);
        vm.prank(address(entryPoint));
        vm.expectRevert(ZkAceAccountV2.AccountPaused.selector);
        ctxAccount.confirmGuardianUpdate();

        vm.prank(address(entryPoint));
        ctxAccount.cancelGuardianUpdate();
        assertFalse(ctxAccount.guardianUpdatePending());

        // Unpause, re-propose, wait 48h, confirm -> now in 2-of-2 Hybrid mode (authEpoch == 1)!
        vm.prank(address(entryPoint));
        ctxAccount.setPaused(false);
        vm.prank(address(entryPoint));
        ctxAccount.proposeGuardianUpdate(guardianAddr);
        skip(2 days + 1);
        vm.prank(address(entryPoint));
        ctxAccount.confirmGuardianUpdate();
        assertEq(ctxAccount.guardian(), guardianAddr);
        assertEq(ctxAccount.authEpoch(), 1);

        // Simulate transient browser malware harvesting a PQ-only EIP-1271 sig AND a future-nonce
        // UserOp sig while 2-of-2 Hybrid is active (without Ledger ECDSA approval):
        bytes memory harvestedEip1271Pq = ctxValidator.signEip1271(
            commitment,
            address(ctxAccount),
            ctxAccount.pqEip1271Message(DIGEST_1271),
            42161
        );
        bytes memory harvestedFutureUserOpPq = ctxValidator.signUserOp(
            commitment,
            ctxAccount.pqUserOpMessage(OP_HASH_1),
            1,
            42161
        );

        // Pure PQ sig alone rejected while hybrid active; 2-of-2 hybrid sig accepted!
        bytes memory pq0 = ctxValidator.signUserOp(commitment, ctxAccount.pqUserOpMessage(OP_HASH_0), 0, 42161);
        vm.prank(address(entryPoint));
        assertEq(ctxAccount.validateUserOp(_makeOp(pq0), OP_HASH_0, 0), 1);
        bytes memory ec0 = _signEcdsa(guardianPk, ctxAccount.hybridUserOpDigest(OP_HASH_0, 0));
        vm.prank(address(entryPoint));
        assertEq(ctxAccount.validateUserOp(_makeOp(bytes.concat(pq0, ec0)), OP_HASH_0, 0), 0);
        assertEq(ctxAccount.zkNonce(), 1);

        // Quantum Sunset: cleanly disable ECDSA back to address(0) after 48h timelock (authEpoch -> 2)!
        vm.prank(address(entryPoint));
        ctxAccount.proposeGuardianUpdate(address(0));
        skip(2 days + 1);
        vm.prank(address(entryPoint));
        ctxAccount.confirmGuardianUpdate();
        assertEq(ctxAccount.guardian(), address(0));
        assertEq(ctxAccount.authEpoch(), 2);

        // CRITICAL POST-SUNSET REPLAY DEFENSE:
        // Neither the harvested EIP-1271 PQ sig nor the pre-signed future-nonce UserOp PQ sig can replay!
        assertEq(
            ctxAccount.isValidSignature(DIGEST_1271, harvestedEip1271Pq),
            bytes4(0xffffffff),
            "Harvested pre-sunset EIP-1271 PQ sig MUST fail after Quantum Sunset"
        );
        vm.prank(address(entryPoint));
        assertEq(
            ctxAccount.validateUserOp(_makeOp(harvestedFutureUserOpPq), OP_HASH_1, 0),
            1,
            "Harvested pre-sunset future-nonce UserOp PQ sig MUST fail after Quantum Sunset"
        );

        // Fresh post-sunset Pure PQ sig works cleanly at nonce 1, epoch 2!
        bytes memory freshPq1 = ctxValidator.signUserOp(commitment, ctxAccount.pqUserOpMessage(OP_HASH_1), 1, 42161);
        vm.prank(address(entryPoint));
        assertEq(ctxAccount.validateUserOp(_makeOp(freshPq1), OP_HASH_1, 0), 0);
        assertEq(ctxAccount.zkNonce(), 2);

        // Fresh EIP-1271 works, then `invalidateSignatures()` revokes it immediately (even while paused)!
        bytes memory fresh1271 = ctxValidator.signEip1271(
            commitment,
            address(ctxAccount),
            ctxAccount.pqEip1271Message(DIGEST_1271),
            42161
        );
        assertEq(ctxAccount.isValidSignature(DIGEST_1271, fresh1271), bytes4(0x1626ba7e));

        vm.prank(address(entryPoint));
        ctxAccount.setPaused(true);
        vm.prank(address(entryPoint));
        ctxAccount.invalidateSignatures();
        assertEq(ctxAccount.authEpoch(), 3);
        vm.prank(address(entryPoint));
        ctxAccount.setPaused(false);

        assertEq(
            ctxAccount.isValidSignature(DIGEST_1271, fresh1271),
            bytes4(0xffffffff),
            "invalidateSignatures() must immediately revoke prior EIP-1271 signatures"
        );
    }

    function test_selfBrickGuardsAndErc165SupportsInterface() public {
        // ERC-165 declares IERC1271, IERC721Receiver, IERC1155Receiver, IERC165
        assertTrue(account.supportsInterface(type(IERC1271).interfaceId));
        assertTrue(account.supportsInterface(type(IERC721Receiver).interfaceId));
        assertTrue(account.supportsInterface(type(IERC1155Receiver).interfaceId));
        assertTrue(account.supportsInterface(type(IERC165).interfaceId));
        assertFalse(account.supportsInterface(bytes4(0xffffffff)));

        // Cannot upgrade validator to self or EntryPoint
        vm.prank(address(entryPoint));
        vm.expectRevert(ZkAceAccountV2.InvalidValidator.selector);
        account.proposeValidatorUpgrade(IPqValidator(address(account)), commitment);

        vm.prank(address(entryPoint));
        vm.expectRevert(ZkAceAccountV2.InvalidValidator.selector);
        account.proposeValidatorUpgrade(IPqValidator(address(entryPoint)), commitment);
    }
}
