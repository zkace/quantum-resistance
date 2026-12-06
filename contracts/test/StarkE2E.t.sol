// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "forge-std/Test.sol";
import "../src/StarkVerifier.sol";
import "../src/StarkZkAceAccount.sol";
import "account-abstraction/interfaces/IEntryPoint.sol";
import "account-abstraction/interfaces/PackedUserOperation.sol";

/// @title STARK E2E Test — real Winterfell proofs verified on-chain
/// @notice Exercises the fixed Poseidon2 identity AIR and the ERC-4337 account
///         context binding with real Solidity verification.
contract StarkE2ETest is Test {
    StarkVerifier verifier;
    StarkZkAceAccount account;
    IEntryPoint entryPoint;

    address payable recipientA = payable(address(0xA11CE));
    address payable recipientB = payable(address(0xB0B));

    function setUp() public {
        vm.chainId(42161);
        verifier = new StarkVerifier();
        entryPoint = IEntryPoint(address(0xBEEF));
        account = new StarkZkAceAccount(entryPoint, verifier, _idComFromInputs(_proof0Inputs()));
        vm.deal(address(account), 1 ether);
    }

    function _proof0Inputs() internal pure returns (uint64[17] memory inputs) {
        inputs = [
            uint64(8271581651495716502),
            uint64(16001658086253736529),
            uint64(17412497344480678869),
            uint64(14487308118383058397),
            uint64(0),
            uint64(42161),
            uint64(43690),
            uint64(48059),
            uint64(52428),
            uint64(56797),
            uint64(0),
            uint64(0),
            uint64(0),
            uint64(0),
            uint64(0),
            uint64(0),
            uint64(0)
        ];
    }

    function _proof1Inputs() internal pure returns (uint64[17] memory inputs) {
        inputs = [
            uint64(8271581651495716502),
            uint64(16001658086253736529),
            uint64(17412497344480678869),
            uint64(14487308118383058397),
            uint64(1),
            uint64(42161),
            uint64(6221456676828429521),
            uint64(14654874521733883415),
            uint64(4140098196455245230),
            uint64(6313740963779605554),
            uint64(0),
            uint64(0),
            uint64(0),
            uint64(0),
            uint64(0),
            uint64(0),
            uint64(0)
        ];
    }

    function _loadProof(string memory name) internal view returns (bytes memory) {
        string memory hexStr = vm.readFile(string.concat("contracts/test/fixtures/", name, ".hex"));
        return vm.parseBytes(hexStr);
    }

    function _idComFromInputs(uint64[17] memory inputs) internal pure returns (bytes32) {
        return bytes32(
            (uint256(inputs[0]) << 192) | (uint256(inputs[1]) << 128) | (uint256(inputs[2]) << 64) | uint256(inputs[3])
        );
    }

    function _userOpHashFromInputs(uint64[17] memory inputs) internal pure returns (bytes32) {
        return bytes32(
            (uint256(inputs[6]) << 192) | (uint256(inputs[7]) << 128) | (uint256(inputs[8]) << 64) | uint256(inputs[9])
        );
    }

    function _signature(bytes memory proof, uint64[17] memory inputs) internal pure returns (bytes memory) {
        return abi.encode(proof, inputs);
    }

    function _userOp(bytes memory signature) internal view returns (PackedUserOperation memory op) {
        op.sender = address(account);
        op.signature = signature;
    }

    function _validate(bytes memory proof, uint64[17] memory inputs, bytes32 userOpHash) internal {
        PackedUserOperation memory op = _userOp(_signature(proof, inputs));
        vm.prank(address(entryPoint));
        uint256 validationData = account.validateUserOp(op, userOpHash, 0);
        assertEq(validationData, 0);
    }

    function test_realStarkProofVerifies() public {
        bytes memory proof = _loadProof("stark_proof");
        bool result = verifier.verifyProof(proof, _proof0Inputs());
        assertTrue(result, "real STARK proof must verify on-chain");
    }

    function test_realStarkProofGas() public {
        bytes memory proof = _loadProof("stark_proof");
        uint256 gasBefore = gasleft();
        verifier.verifyProof(proof, _proof0Inputs());
        uint256 gasUsed = gasBefore - gasleft();
        emit log_named_uint("STARK E2E verification gas", gasUsed);
        assertTrue(gasUsed < 20_000_000, "gas must stay under the Foundry block budget");
    }

    function test_twoRealProofTransactionsValidateAndExecute() public {
        uint64[17] memory inputs0 = _proof0Inputs();
        uint64[17] memory inputs1 = _proof1Inputs();

        _validate(_loadProof("stark_proof"), inputs0, _userOpHashFromInputs(inputs0));
        vm.prank(address(entryPoint));
        account.execute(recipientA, 0.01 ether, "");

        _validate(_loadProof("stark_proof_nonce1"), inputs1, keccak256(hex"1234"));
        vm.prank(address(entryPoint));
        account.execute(recipientB, 0.02 ether, "");

        assertEq(recipientA.balance, 0.01 ether);
        assertEq(recipientB.balance, 0.02 ether);
        assertEq(account.zkNonce(), 2);
    }

    function test_replayOfRealProofRejectedBeforeVerifierCall() public {
        uint64[17] memory inputs = _proof0Inputs();
        bytes memory proof = _loadProof("stark_proof");
        bytes32 userOpHash = _userOpHashFromInputs(inputs);

        _validate(proof, inputs, userOpHash);

        PackedUserOperation memory op = _userOp(_signature(proof, inputs));
        vm.prank(address(entryPoint));
        vm.expectPartialRevert(StarkZkAceAccount.NonceMismatch.selector);
        account.validateUserOp(op, userOpHash, 0);
    }

    function test_realProofCannotBeMovedToAnotherUserOpHash() public {
        uint64[17] memory inputs = _proof0Inputs();
        PackedUserOperation memory op = _userOp(_signature(_loadProof("stark_proof"), inputs));

        vm.prank(address(entryPoint));
        vm.expectPartialRevert(StarkZkAceAccount.UserOpHashMismatch.selector);
        account.validateUserOp(op, bytes32(uint256(2)), 0);
    }

    function test_tamperedProofRejectedByAccount() public {
        uint64[17] memory inputs = _proof0Inputs();
        bytes memory proof = _loadProof("stark_proof");
        proof[0] = bytes1(uint8(proof[0]) ^ 0xFF);
        PackedUserOperation memory op = _userOp(_signature(proof, inputs));

        vm.prank(address(entryPoint));
        vm.expectPartialRevert(StarkZkAceAccount.InvalidProof.selector);
        account.validateUserOp(op, _userOpHashFromInputs(inputs), 0);
    }

    function test_tamperedVerifierInputsRejected() public {
        bytes memory proof = _loadProof("stark_proof");
        uint64[17] memory badInputs = _proof0Inputs();
        badInputs[0] = 0xDEAD;
        vm.expectRevert();
        verifier.verifyProof(proof, badInputs);
    }

    function test_numQZeroRejected() public {
        bytes memory proof = _loadProof("stark_proof");
        assembly {
            mstore(add(add(proof, 0x20), 9504), 0)
        }
        vm.expectRevert(StarkVerifier.QueryCountInvalid.selector);
        verifier.verifyProof(proof, _proof0Inputs());
    }

    function test_numQTooLargeRejected() public {
        bytes memory proof = _loadProof("stark_proof");
        assembly {
            mstore(add(add(proof, 0x20), 9504), 999)
        }
        vm.expectRevert(StarkVerifier.QueryCountInvalid.selector);
        verifier.verifyProof(proof, _proof0Inputs());
    }
}
