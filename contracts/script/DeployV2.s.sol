// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "forge-std/Script.sol";
import "../src/SphincsC7Validator.sol";
import "../src/StarkVerifierV2.sol";
import "../src/ZkAceAccountFactoryV2.sol";
import "../src/IPqValidator.sol";
import "account-abstraction/interfaces/IEntryPoint.sol";

/// @title DeployV2
/// @notice Deterministic CREATE2 deployment of the ZK-ACE v2 modular post-quantum stack:
///         1. SphincsC7Validator  (~96k gas, 3,704 B, pure Keccak-256, 128-bit PQ default)
///         2. StarkVerifierV2     (True-ZK 128-row Poseidon2 STARK, optional research module)
///         3. ZkAceAccountFactoryV2 (ERC-4337 v0.7 idempotent CREATE2 factory)
///
///         Using deterministic CREATE2 salts ensures identical contract addresses across
///         Ethereum Mainnet, Arbitrum One, Base, and Optimism, giving every user the
///         exact same counterfactual vault address on all supported chains.
contract DeployV2 is Script {
    bytes32 public constant SALT_SPHINCS = keccak256("ZK-ACE:v2:SphincsC7Validator");
    bytes32 public constant SALT_STARK = keccak256("ZK-ACE:v2:StarkVerifierV2");
    bytes32 public constant SALT_FACTORY = keccak256("ZK-ACE:v2:ZkAceAccountFactoryV2");

    function run() external {
        address entryPointAddr = vm.envOr(
            "ENTRY_POINT",
            address(0x0000000071727De22E5E9d8BAf0edAc6f37da032)
        );

        vm.startBroadcast();

        SphincsC7Validator sphincsValidator = new SphincsC7Validator{salt: SALT_SPHINCS}();
        console.log("SphincsC7Validator:", address(sphincsValidator));

        StarkVerifierV2 starkValidator = new StarkVerifierV2{salt: SALT_STARK}();
        console.log("StarkVerifierV2:", address(starkValidator));

        ZkAceAccountFactoryV2 factory = new ZkAceAccountFactoryV2{salt: SALT_FACTORY}(
            IEntryPoint(entryPointAddr),
            IPqValidator(address(sphincsValidator))
        );
        console.log("ZkAceAccountFactoryV2:", address(factory));
        console.log("EntryPoint v0.7:", entryPointAddr);

        vm.stopBroadcast();
    }
}
