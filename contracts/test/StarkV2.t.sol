// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "forge-std/Test.sol";
import "../src/StarkVerifierV2.sol";
import "../src/SphincsC7Validator.sol";
import "../src/ZkAceAccountV2.sol";
import "../src/ZkAceAccountFactoryV2.sol";
import "account-abstraction/interfaces/IEntryPoint.sol";
import "account-abstraction/interfaces/PackedUserOperation.sol";

contract StarkV2Test is Test {
    StarkVerifierV2 starkValidator;
    SphincsC7Validator sphincsValidator;
    ZkAceAccountFactoryV2 factory;
    ZkAceAccountV2 account;
    IEntryPoint entryPoint;

    bytes32 starkCom;
    bytes starkProof0;
    bytes starkProof1;
    bytes starkProof1271;

    bytes32 sphincsCom;
    bytes sphincsSig0;

    bytes32 constant OP_HASH_0 = bytes32(uint256(0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA));
    bytes32 constant OP_HASH_1 = bytes32(uint256(0xBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB));
    bytes32 constant DIGEST_1271 = bytes32(uint256(0xCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC));

    function setUp() public {
        vm.chainId(42161);
        starkValidator = new StarkVerifierV2();
        sphincsValidator = new SphincsC7Validator();
        entryPoint = IEntryPoint(address(0x0000000071727De22E5E9d8BAf0edAc6f37da032));
        factory = new ZkAceAccountFactoryV2(entryPoint, sphincsValidator);

        starkCom = bytes32(vm.parseBytes(vm.readFile("contracts/test/fixtures/stark_v2/commitment.hex")));
        starkProof0 = vm.parseBytes(vm.readFile("contracts/test/fixtures/stark_v2/proof_nonce0.hex"));
        starkProof1 = vm.parseBytes(vm.readFile("contracts/test/fixtures/stark_v2/proof_nonce1.hex"));
        starkProof1271 = vm.parseBytes(vm.readFile("contracts/test/fixtures/stark_v2/proof_eip1271.hex"));

        sphincsCom = bytes32(vm.parseBytes(vm.readFile("contracts/test/fixtures/sphincs/commitment.hex")));
        sphincsSig0 = vm.parseBytes(vm.readFile("contracts/test/fixtures/sphincs/sig_nonce0.hex"));

        account = factory.createAccount(starkValidator, starkCom, 0);
        vm.deal(address(account), 1 ether);
    }

    function test_starkV2_verifiesRealTrueZkProofAndMeasuresGas() public {
        bytes memory proof = starkProof0;
        uint256 g0 = gasleft();
        bool ok = starkValidator.verify(starkCom, OP_HASH_0, 0, 42161, proof);
        uint256 gasUsed = g0 - gasleft();
        emit log_named_uint("StarkVerifierV2.verify gas (True-ZK 128-row + FRI)", gasUsed);
        emit log_named_uint("StarkVerifierV2 proof bytes", proof.length);
        assertTrue(ok, "Real STARK v2 proof must verify on-chain");
        assertLt(gasUsed, 4_500_000, "STARK v2 must be drastically cheaper than v1's 10.46M gas");
    }

    function test_starkV2_rejectsTrailingBytesNonCanonicalFieldFriComAndTamperWithoutReverting() public view {
        bytes memory p = starkProof0;

        // Wrong context bindings
        assertFalse(starkValidator.verify(starkCom, OP_HASH_0, 1, 42161, p));
        assertFalse(starkValidator.verify(starkCom, OP_HASH_0, 0, 8453, p));
        assertFalse(starkValidator.verify(starkCom, OP_HASH_1, 0, 42161, p));
        assertFalse(starkValidator.verify(starkCom ^ bytes32(uint256(1)), OP_HASH_0, 0, 42161, p));

        // Malformed / short / dummy returns false (never reverts!)
        assertFalse(starkValidator.verify(starkCom, OP_HASH_0, 0, 42161, ""));
        assertFalse(starkValidator.verify(starkCom, OP_HASH_0, 0, 42161, hex"deadbeef"));

        // Trailing garbage byte MUST be rejected (no proof malleability!)
        bytes memory extended = abi.encodePacked(p, bytes1(0x00));
        assertFalse(starkValidator.verify(starkCom, OP_HASH_0, 0, 42161, extended));

        // Non-canonical Goldilocks element (>= P = 0xFFFFFFFF00000001) in OOD frame MUST fail
        bytes memory badOod = new bytes(p.length);
        for (uint256 i = 0; i < p.length; i++) badOod[i] = p[i];
        // Write 0xFFFFFFFFFFFFFFFF at O_OOD (offset 136)
        for (uint256 i = 0; i < 8; i++) badOod[136 + i] = 0xFF;
        assertFalse(starkValidator.verify(starkCom, OP_HASH_0, 0, 42161, badOod));

        // Tampered friCom1 (bytes 96..128) MUST fail (v1 Flaw #2 regression!)
        bytes memory badFri1 = new bytes(p.length);
        for (uint256 i = 0; i < p.length; i++) badFri1[i] = p[i];
        badFri1[96] = bytes1(uint8(badFri1[96]) ^ 0x01);
        assertFalse(starkValidator.verify(starkCom, OP_HASH_0, 0, 42161, badFri1));

        // Tampered FRI remainder coeff MUST fail friCom1 check
        bytes memory badRem = new bytes(p.length);
        for (uint256 i = 0; i < p.length; i++) badRem[i] = p[i];
        badRem[616] = bytes1(uint8(badRem[616]) ^ 0x01);
        assertFalse(starkValidator.verify(starkCom, OP_HASH_0, 0, 42161, badRem));

        // Tampered query eval MUST fail Merkle check
        bytes memory badQ = new bytes(p.length);
        for (uint256 i = 0; i < p.length; i++) badQ[i] = p[i];
        badQ[1128] = bytes1(uint8(badQ[1128]) ^ 0x01);
        assertFalse(starkValidator.verify(starkCom, OP_HASH_0, 0, 42161, badQ));

        // Tampered final sibling hash MUST fail batch Merkle check
        bytes memory badSib = new bytes(p.length);
        for (uint256 i = 0; i < p.length; i++) badSib[i] = p[i];
        badSib[p.length - 1] = bytes1(uint8(badSib[p.length - 1]) ^ 0x01);
        assertFalse(starkValidator.verify(starkCom, OP_HASH_0, 0, 42161, badSib));
    }

    function test_starkV2_eip1271DomainSeparation() public view {
        address targetAccount = address(0x1111111111111111111111111111111111111111);
        assertTrue(starkValidator.verifyEip1271(starkCom, targetAccount, DIGEST_1271, 42161, starkProof1271));
        assertFalse(starkValidator.verifyEip1271(starkCom, address(0x2222), DIGEST_1271, 42161, starkProof1271));
        assertFalse(starkValidator.verify(starkCom, DIGEST_1271, 0, 42161, starkProof1271));
    }

    function test_starkV2_rejectsOversizedProofWithoutReverting() public view {
        bytes memory huge = new bytes(70_000);
        assertFalse(starkValidator.verify(starkCom, OP_HASH_0, 0, 42161, huge));
    }

    function test_accountUpgradesLiveFromSphincsC7ToStarkV2AndBumpsAuthEpoch() public {
        // Deploy default SPHINCS- C7 vault
        ZkAceAccountV2 vault = factory.createDefaultAccount(sphincsCom, 0);
        vm.deal(address(vault), 1 ether);
        assertEq(address(vault.validator()), address(sphincsValidator));
        assertEq(vault.authEpoch(), 0);

        // Propose upgrading live vault from SPHINCS- C7 -> STARK v2 (zero address migration!)
        vm.prank(address(entryPoint));
        vault.proposeValidatorUpgrade(starkValidator, starkCom);

        vm.warp(block.timestamp + 2 days + 1);
        vm.prank(address(entryPoint));
        vault.confirmValidatorUpgrade();

        assertEq(address(vault.validator()), address(starkValidator));
        assertEq(vault.idCom(), starkCom);
        assertEq(vault.zkNonce(), 0);
        assertEq(vault.authEpoch(), 1, "authEpoch must increment on live validator upgrade");
        assertTrue(starkValidator.verify(starkCom, OP_HASH_1, 1, 42161, starkProof1));
    }
}
