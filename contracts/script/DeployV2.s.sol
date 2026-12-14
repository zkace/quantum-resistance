// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "forge-std/Script.sol";
import "../src/SphincsC7Validator.sol";
import "../src/StarkVerifierV2.sol";
import "../src/PqMultisigValidator.sol";
import "../src/ZkAceSafeGuard.sol";
import "../src/ZkAceAccountFactoryV2.sol";
import "../src/IPqValidator.sol";
import "account-abstraction/interfaces/IEntryPoint.sol";

/// @title DeployV2
/// @notice Idempotent deterministic CREATE2 deployment of the ZK-ACE v2 modular post-quantum stack:
///         1. SphincsC7Validator  (~106k gas, 3,704 B, pure Keccak-256, 128-bit PQ default)
///         2. StarkVerifierV2     (True-ZK 128-row Poseidon2 STARK, optional research module)
///         3. ZkAceAccountFactoryV2 (ERC-4337 v0.7 idempotent CREATE2 factory)
///         4. PqMultisigValidator (SPHINCS C7, 3704 bytes)
///         5. ZkAceSafeGuard (independent Safe transaction guard)
///
///         Using deterministic CREATE2 salts ensures identical contract addresses across
///         Ethereum Mainnet, Arbitrum One, Base, and Optimism, giving every user the
///         exact same counterfactual vault address on all supported chains.
///         Already-deployed contracts are skipped only if their runtime codehash matches.
contract DeployV2 is Script {
    bytes32 public constant SALT_SPHINCS = keccak256("ZK-ACE:v2:SphincsC7Validator");
    bytes32 public constant SALT_STARK = keccak256("ZK-ACE:v2:StarkVerifierV2");
    bytes32 public constant SALT_MULTISIG = keccak256("ZK-ACE:v2:PqMultisigValidator");
    bytes32 public constant SALT_GUARD = keccak256("ZK-ACE:v2:ZkAceSafeGuard");
    bytes32 public constant SALT_FACTORY = keccak256("ZK-ACE:v2:ZkAceAccountFactoryV2");

    bytes32 internal constant HASH_SPHINCS =
        0x0d6e4cc1666517f9c4d8debb13935e9ee2cf282a083884064bc8359d654b5b02;
    bytes32 internal constant HASH_STARK =
        0x2692f292446cf246102f8ea7acaa6bcb3fe4fe849c8df65e096b4331e4d85c54;
    bytes32 internal constant HASH_FACTORY =
        0xad70f27cc4b9c92efcee0ebcef4c81670010381678d2b167859972a7f264cffc;
    bytes32 internal constant HASH_MULTISIG =
        0x2bf4f66edea320e5674a3352e3be1b3fcf8ab47e731a7f83f760e165153ebc10;
    bytes32 internal constant HASH_GUARD =
        0xe711bfec738d91203d2533dbbb8dc2ef97b1ead367c24f54fc743d60888f7bf0;

    function _checkExisting(
        bytes32 salt,
        bytes memory initCode,
        bytes32 expectedRuntimeHash,
        string memory label
    ) internal view returns (address predicted, bool alreadyDeployed) {
        predicted = vm.computeCreate2Address(salt, keccak256(initCode));
        if (predicted.code.length > 0) {
            require(
                predicted.codehash == expectedRuntimeHash,
                string.concat(label, ": unexpected bytecode at predicted CREATE2 address")
            );
            return (predicted, true);
        }
        return (predicted, false);
    }

    function run() external {
        address entryPointAddr = vm.envOr(
            "ENTRY_POINT",
            address(0x0000000071727De22E5E9d8BAf0edAc6f37da032)
        );

        vm.startBroadcast();

        (address sphincsAddr, bool sphincsExists) = _checkExisting(
            SALT_SPHINCS, type(SphincsC7Validator).creationCode, HASH_SPHINCS, "SphincsC7Validator"
        );
        if (!sphincsExists) {
            sphincsAddr = address(new SphincsC7Validator{salt: SALT_SPHINCS}());
        }
        console.log("SphincsC7Validator:", sphincsAddr);

        (address starkAddr, bool starkExists) = _checkExisting(
            SALT_STARK, type(StarkVerifierV2).creationCode, HASH_STARK, "StarkVerifierV2"
        );
        if (!starkExists) {
            starkAddr = address(new StarkVerifierV2{salt: SALT_STARK}());
        }
        console.log("StarkVerifierV2:", starkAddr);

        bytes memory factoryInit = abi.encodePacked(
            type(ZkAceAccountFactoryV2).creationCode,
            abi.encode(IEntryPoint(entryPointAddr), IPqValidator(sphincsAddr))
        );
        (address factoryAddr, bool factoryExists) = _checkExisting(
            SALT_FACTORY, factoryInit, HASH_FACTORY, "ZkAceAccountFactoryV2"
        );
        if (!factoryExists) {
            factoryAddr = address(
                new ZkAceAccountFactoryV2{salt: SALT_FACTORY}(
                    IEntryPoint(entryPointAddr), IPqValidator(sphincsAddr)
                )
            );
        }
        console.log("ZkAceAccountFactoryV2:", factoryAddr);
        console.log("EntryPoint v0.7:", entryPointAddr);

        bytes memory multisigInit = abi.encodePacked(
            type(PqMultisigValidator).creationCode,
            abi.encode(IPqValidator(sphincsAddr), uint256(3704))
        );
        (address multisigAddr, bool multisigExists) = _checkExisting(
            SALT_MULTISIG, multisigInit, HASH_MULTISIG, "PqMultisigValidator"
        );
        if (!multisigExists) {
            multisigAddr = address(
                new PqMultisigValidator{salt: SALT_MULTISIG}(IPqValidator(sphincsAddr), 3704)
            );
        }
        console.log("PqMultisigValidator:", multisigAddr);

        (address guardAddr, bool guardExists) = _checkExisting(
            SALT_GUARD, type(ZkAceSafeGuard).creationCode, HASH_GUARD, "ZkAceSafeGuard"
        );
        if (!guardExists) {
            guardAddr = address(new ZkAceSafeGuard{salt: SALT_GUARD}());
        }
        console.log("ZkAceSafeGuard:", guardAddr);
        vm.stopBroadcast();
    }
}
