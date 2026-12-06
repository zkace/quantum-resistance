// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "forge-std/Script.sol";
import "../src/StarkVerifier.sol";
import "../src/StarkZkAceAccountFactory.sol";
import "../src/IStarkVerifier.sol";
import "account-abstraction/interfaces/IEntryPoint.sol";

contract Deploy is Script {
    function run() external {
        address entryPointAddr = vm.envOr("ENTRY_POINT", address(0x0000000071727De22E5E9d8BAf0edAc6f37da032));

        vm.startBroadcast();

        // Deploy the fixed STARK stack: verifier + CREATE2 account factory.
        StarkVerifier starkVerifier = new StarkVerifier();
        console.log("StarkVerifier:", address(starkVerifier));

        StarkZkAceAccountFactory starkFactory = new StarkZkAceAccountFactory(
            IEntryPoint(entryPointAddr),
            IStarkVerifier(address(starkVerifier))
        );
        console.log("StarkFactory:", address(starkFactory));
        console.log("EntryPoint:", entryPointAddr);

        vm.stopBroadcast();
    }
}
