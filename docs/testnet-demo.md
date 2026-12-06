# Public testnet demo

This is a CLI demo, separate from the preview-only production vault. A local
fork receipt is not a public transaction. A network is ready only after
all four expected runtimes are verified on that public RPC.

| CLI network | Public testnet | Chain ID |
| --- | --- | ---: |
| arbitrum | Arbitrum Sepolia | 421614 |
| base | Base Sepolia | 84532 |
| optimism | OP Sepolia | 11155420 |
| ethereum | Ethereum Sepolia | 11155111 |

From the repository root, with Git, Node.js, npm and Foundry installed:

```sh
git submodule update --init --recursive
forge build
npm ci --prefix vault-app
npm test --prefix vault-app
node vault-app/scripts/testnet-demo.mjs check arbitrum
```

Choose one of the four network names for each command. The optional final
argument to `check` is a public address to query for test ETH. No key is read
in check mode. Check aborts on an unexpected chain ID, infrastructure hash,
release artifact address, or existing runtime.

On a funded **dedicated testnet-only** signer, set `ZKACE_TESTNET_KEY` via
your local secret manager. Never put a key in Git, command history, or chat.
First the maintainer runs `deploy` once per network. A prospect then runs
`demo` with their own testnet signer:

```sh
node vault-app/scripts/testnet-demo.mjs deploy arbitrum
node vault-app/scripts/testnet-demo.mjs demo arbitrum
```

Deploy verifies existing contracts and skips them. Demo sends a real ERC-4337
v0.7 UserOperation with a SPHINCS signature, calling the demo signer with zero
value. It pays gas in test ETH and tops up the smart account's EntryPoint
deposit if needed; unused prefund remains in that demo account. It reports
success only after finding the matching successful UserOperationEvent in the
receipt. Preserve the dedicated gas signer to reproduce the demo account.
The helper has a 0.02 test ETH cap per transaction, not a total cost estimate.

For a rehearsal, start Anvil bound to 127.0.0.1:18545, forked from the selected
testnet with its chain ID. Run `rehearse` instead of `deploy` or `demo`.
Rehearsal uses an ephemeral local-only signer, creates no public transaction,
and never reads `ZKACE_TESTNET_KEY`.
