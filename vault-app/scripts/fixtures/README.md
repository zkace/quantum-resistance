# Offline Canonical Dependency Runtime Bytecode Fixtures

These three hex files contain the immutable canonical runtime bytecodes required for pure-offline EntryPoint v0.7 + CREATE2 local Anvil simulation:

- `entrypoint-v07-runtime.hex` — ERC-4337 EntryPoint v0.7 at `0x0000000071727De22E5E9d8BAf0edAc6f37da032` (`keccak256 = 0x8db5ff695839d655407cc8490bb7a5d82337a86a6b39c3f0258aa6c3b582fc58`)
- `sender-creator-v07-runtime.hex` — EntryPoint v0.7 `SenderCreator` (`CREATE` nonce 1 from EntryPoint) at `0xEFC2c1444eBCC4Db75e7613d20C6a62fF67A167C` (`keccak256 = 0x283c9d14378f5f4c4e24045b87d621d48443fa5b4af7dd7180a599b3756a7689`)
- `create2-deployer-runtime.hex` — Nick's deterministic CREATE2 deployer at `0x4e59b44847b379578588920ca78fbf26c0b4956c` (`keccak256 = 0x2fa86add0aed31f33a762c9d88e807c475bd51d0f52bd0955754b2608f7e4989`)

`npm --prefix vault-app run verify:offline` verifies all three fixture hashes locally with zero network access.

## Seeding a Pure Offline Anvil Node for Local Vault Simulation

Because `contracts/lib/account-abstraction` pins EntryPoint v0.8 (`0x433708...`), a purely offline local Anvil node (without forking mainnet) needs canonical v0.7 runtime bytecode (including `SenderCreator` for counterfactual `initCode` deployment) injected before `vault-app` unlocks local simulation:

```bash
cast rpc anvil_setCode 0x0000000071727De22E5E9d8BAf0edAc6f37da032 "$(cat vault-app/scripts/fixtures/entrypoint-v07-runtime.hex)" --rpc-url http://127.0.0.1:8545
cast rpc anvil_setCode 0xEFC2c1444eBCC4Db75e7613d20C6a62fF67A167C "$(cat vault-app/scripts/fixtures/sender-creator-v07-runtime.hex)" --rpc-url http://127.0.0.1:8545
cast rpc anvil_setCode 0x4e59b44847b379578588920ca78fbf26c0b4956c "$(cat vault-app/scripts/fixtures/create2-deployer-runtime.hex)" --rpc-url http://127.0.0.1:8545
```

The fixture check derives the SenderCreator address from EntryPoint nonce 1. These local bytes do not prove public availability.

Then deploy the five ZK-ACE v2 contracts locally via `CREATE2` and configure a loopback Anvil RPC + loopback bundler in Vault Settings. Public mainnet deposits remain locked (`PUBLIC_LIVE_RELEASE_ENABLED = false`).
