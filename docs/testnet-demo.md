# Public testnet demo

The CLI is separate from the pre-audit vault. The public vault stays locked.
Start offline with Node 24, the locked vault dependencies, initialized submodules
and Foundry with the pinned compiler available. From the repository root run

```sh
forge build --offline
npm --prefix vault-app run verify:offline
npm --prefix vault-app test -- --maxWorkers=2
node vault-app/scripts/testnet-demo.mjs --help
node vault-app/scripts/testnet-demo.mjs offline
```

The last command prints a `zkace-testnet-plan/1` inventory with `networkChecked: false`.
It checks the local build, predicted addresses, runtime hashes and embedded account
data. The artifact directory is `FOUNDRY_OUT` or `contracts/out`. This path needs no
signer or RPC. Mock tests use the same code and local fixtures.

| CLI name | Testnet | Chain ID |
| --- | --- | ---: |
| arbitrum | Arbitrum Sepolia | 421614 |
| base | Base Sepolia | 84532 |
| optimism | OP Sepolia | 11155420 |
| ethereum | Ethereum Sepolia | 11155111 |

## Network modes require a separate decision

Only use these modes in an authorized testnet exercise. No public run is asserted.
Append the CLI name to each mode. The network list and public RPCs are fixed.

- `check` queries the public RPC without a signer. An optional trailing public address
  requests its test ETH balance and discloses it to that RPC. Checks cover chain ID,
  EntryPoint v0.7, its SenderCreator, the CREATE2 deployer and five expected runtimes
  (C7, STARK v2, factory, multisig and Guard). Exit 0 means matches, 2 means missing
  project contracts and 1 means an error, including missing infrastructure or a mismatch.
- `deploy` is for maintainers. It creates missing project contracts and verifies runtime
  code after each transaction. `demo` requires them all and sends a C7 UserOperation
  through EntryPoint v0.7. The operation calls the test signer with zero value.
  This does not test Safe enrollment, a commercial bundler, sponsorship or end-user custody.
- Both write modes submit actual public testnet transactions. They require a dedicated,
  disposable testnet-only signer via `ZKACE_TESTNET_KEY` from a local secret manager.
  Never share, commit or type credentials in a command. Keep that same test signer to
  reproduce the demo account on that network. Gas and account prefunding use test ETH.
  Unused prefund remains at EntryPoint. The 0.02 test ETH check covers the requested
  gas limit times max fee plus value per transaction. It is neither a total budget nor
  a guarantee about additional network fees.
- `rehearse` expects a separate Anvil fork of that testnet at `127.0.0.1:18545` with the
  matching chain ID. It uses a temporary local signer. Fork creation or uncached reads can
  contact the upstream provider. Only the offline mode is a disconnected rehearsal of
  the artifact inventory.

Success requires a successful transaction and a unique matching EntryPoint
UserOperationEvent with the expected hash, sender, nonce and successful execution.
On interruption, review receipts and current state before retrying. The helper checks
the existing vault runtime, default identity, guardian and pause status, and reads the
vault counter and authorization epoch separately from EntryPoint. A fork receipt is
local evidence only. No check enables public deposits.
