# ZK-ACE v2 Ledger integration status

**Pre-audit preview. No supported Ledger device or firmware combination has been established here.** This checkout contains three local ERC-7730 drafts and a Rust signing primitive. There is no evidence here of registry submission, acceptance, distribution to wallets, a BOLOS app or a Ledger store listing. No external submission or registry query was made in this review.

## What a guardian signs

The vault uses an injected EIP-1193 browser wallet. A user can supply the guardian address manually during setup. Signing still requires the matching ECDSA account on the selected network. The vault requests `eth_signTypedData_v4`, checks the recovered address and appends the 65-byte signature to the PQ authorization. The software cannot tell whether a device holds that ECDSA key.

The `ZK-ACE Vault` version `2` domain includes the chain ID and vault address. `HybridUserOp` signs a UserOp hash, PQ nonce and authorization epoch. `HybridEip1271` signs a digest and epoch. **These requests do not carry decoded transfers, token amounts, call details or message text.** Verify the intended action and digest independently. A calldata descriptor does not expand a hash inside typed data. PQ signing remains in the browser worker or separate offline signer. No direct USB, BLE, WebHID or native Ledger PQ signing path is implemented.

## Local ERC-7730 drafts

| Draft | Scope and limits |
|---|---|
| [Safe Guard calldata](../erc7730/registry/zkace/calldata-ZkAceSafeGuard.json) | Five actions at the predicted Guard address. The atomic execution draft includes operation, inner calldata, gas and refund fields. The approval-only action carries a hash. |
| [Account calldata](../erc7730/registry/zkace/calldata-ZkAceAccountV2.json) | Thirteen actions including batch targets, values and data, timelocks, pause and invalidation. The factory address is a prediction. The factory event, dynamic account resolution and nested tuple display require registry and wallet testing. |
| [Hybrid typed data](../erc7730/registry/zkace/eip712-ZkAceAccountV2.json) | Two domain-specific schemas. Its chain-only entries do not authenticate a particular vault. Determine how to restrict verifying contracts before submission. |

[Local tests](../vault-app/test/erc7730.test.ts) compare three descriptors with a subset of the [vendored v2.1.0 schema](../erc7730/specs/erc7730-v2.schema.json). The local checker handles the draft shapes, including mutually exclusive fields and unknown context fields. It is not a general Draft 2020-12 validator and does not enforce all formats. Tests also check compiled ABI signatures, display paths, predicted addresses, the factory event, chain sets and SDK/vault typed hashes. The [guardian journeys](../vault-app/test/journeys.test.ts) use mocked wallets and recovery.

Run `node vault-app/scripts/ledger-vectors.mjs` after compiling the contracts. The `zkace-ledger-inputs/1` inputs cover 13 account and five Guard formats, with representative empty and nested data, an operation variant and two typed messages. They round-trip ABI encoding with synthetic values. They are unsigned display inputs. For each input record the descriptor hash, wallet, device, firmware, app, chain, expected fields, actual screens, reject and accept behavior and any missing or opaque fields. A missing warning, truncated amount or unexpected contract match blocks a compatibility claim.

Before claiming Clear Signing, run the official Ledger `erc7730` CLI and registry vectors, validate deployed contracts and Sourcify provenance, and test real rendering on each intended app, firmware and wallet combination. Include empty and nested calls, delegatecall warnings, refund amounts, rejection and unsupported inputs. Track submission, review, acceptance and wallet rollout separately. An owner decision and separate authorization are required for any external step.

## Native PQ device concept

[`SphincsCompactSigner`](../crates/zk-ace-sphincs/src/lib.rs) uses streaming tree traversal and caller-provided output. It can be compiled without the crate's default `std` feature. Host tests compare deterministic UserOp and EIP-1271 outputs with the cached signer for selected fixtures. A separate test verifies public contract vectors with the default feature disabled. See the [offline commands](../README.md#testing--verification).

The current API needs a full **3,704-byte output buffer**. Tree traversal array sizes exclude other working arrays, hash state, nested calls and stack frames. A host or generic WASM build cannot establish ST33 memory fit, latency, power behavior or device isolation. The implementation uses software hashing. There is no BOLOS hashing adapter or secure-screen implementation.

The earlier `app-zkace-pq` proposal reserved command concepts `0x01` through `0x05` for commitment, UserOp, Guard approval, Guard possession and EIP-1271. These remain design ideas. Device derivation and recovery compatibility, exact domain binding, consent screens, transport framing and cancellation still need design and review. Fifteen 255-byte payloads is only the arithmetic minimum at that payload size. It is not a tested APDU exchange.

A device prototype would need target builds, stack and timing measurements, simulator and hardware vectors against the Rust and Solidity fixtures, and independent review. Keep this work separate from any Clear Signing registry submission.
