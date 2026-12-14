# ZK-ACE v2: Post-Quantum Modular EVM Wallets

ZK-ACE v2 is a preview ERC-4337 v0.7 smart account with hash-based authorization. Hybrid mode adds an ECDSA guardian. The separate Safe transaction guard adds an approval step to existing Safe owner transactions.

- **Default validator** — SPHINCS⁻ C7 uses Keccak-256 WOTS+C / FORS+C, ERC-7913 and dedicated UserOp and EIP-1271 domains. The 3,704-byte signature targets Category 1 strength. This construction has no FIPS 205 certification.
- **Optional hybrid guardian** — Both PQ authorization and an EIP-712 guardian signature are required. The typed data contains a digest and counters, so check the transaction independently. Guardian updates, including sunset to pure PQ, require a 48-hour delay. The contract updates `authEpoch` on confirmed policy changes and explicit signature invalidation.
- **Safe integration** — `ZkAceSafeGuard` targets the Safe transaction guard interface. Enrollment requires proof of possession. Approval can be persistent or atomic via transient storage. Review module paths separately. The [scanner](website/public/scanner.html) reads nonce indicators, guard configuration, modules, selected proxy slots, and verifies attached `ZkAceSafeGuard` + recognized validator runtime bytecode locally via pure-JS Keccak-256 (capping unverified snapshots below `A+`).
- **Ledger research** — Three local ERC-7730 drafts and a compact Rust C7 signer have offline consistency tests. The guardian uses an injected EIP-1193 wallet. Device support, registry validation, submission and acceptance remain unestablished. See the [integration status](docs/ledger-integration.md).
- **M-of-N Post-Quantum Multisig & Social Recovery (`PqMultisigValidator`) + Air-Gapped Cold Storage (`zk-ace-signer`):** Stateless `IPqValidator` supporting up to 16 independent SPHINCS⁻ C7 signers (zero elliptic curves, zero changes to `ZkAceAccountV2`). Pair with the zero-network offline CLI signer [`crates/zk-ace-signer`](crates/zk-ace-signer/) (supporting UserOp, EIP-1271, SafeGuard PoP & SafeGuard approvals) and Watch-Only Vault Mode so **PQ private keys never touch an online browser**.
- **Local evidence** — 56 Lean public theorem axiom reports, 37 selected source checks and 25 Halmos checks of compiled harnesses with Z3. [Verification scope and assumptions](docs/formal-verification.md) explains the limits.
- **Optional Research Validator — True-ZK STARK v2:** 128-row CSPRNG-blinded Poseidon2 AIR over Goldilocks with full 256-bit secrets, canonical 8-byte packing, 64 KiB proof-size DoS cap, ≥ 28 unique-query floor, non-reverting `_drawExt`, radix-4 FRI folding, and deduplicated batch Merkle proofs (**3,925,716 gas**, **~24.4–24.6 KB** proof, **613,505 bytes** WASM).
- **Client features** — Watch-only and phrase-based accounts, 48-hour validator upgrades, arbitrary calls, atomic batches with encoded Safe Transaction Builder imports, ERC-7677 sponsorship, EIP-1271 signatures and an optional SDK provider for selected EIP-1193/5792/6963 methods.

Based on [ZK-ACE: Identity-Centric Zero-Knowledge Authorization for Post-Quantum Blockchain Systems](https://arxiv.org/abs/2603.07974v2) (Wang, 2026) and the Ethereum Foundation PQ team's SPHINCS⁻ C7 construction.

**Website:** [zkace.io](https://zkace.io) | **Quantum X-Ray:** [zkace.io/scanner.html](https://zkace.io/scanner.html) | **App:** [vault.zkace.io](https://vault.zkace.io) | **Formal Proofs:** [zkace.io/verification.html](https://zkace.io/verification.html) | **FAQ:** [zkace.io/faq.html](https://zkace.io/faq.html) | **Protocol Spec:** [`docs/SPECIFICATION.md`](docs/SPECIFICATION.md) | **FV Report:** [`docs/formal-verification.md`](docs/formal-verification.md)

> **Preview only · Pre-audit.** Do not send funds or use real credentials. Treat all four mainnet targets as preview. The vault enforces an explicit pre-audit release gate (`PUBLIC_LIVE_RELEASE_ENABLED = false` by default) in addition to read-only bytecode checks, so permissionless CREATE2 deployment cannot unlock public mainnet deposits prior to audit sign-off. Earlier v1 deployments are deprecated. See the [status](docs/current-status.md).

---

## 2026 Post-Quantum EVM Benchmarks

Historical project and third-party figures vary by environment. Fork costs and external comparisons are outside the local verification suite.

| Scheme | Hardness Assumption | Verify Gas | Full `handleOps` Gas | Payload Size | Status |
|---|---|---|---|---|---|
| **ZK-ACE v2 · SPHINCS⁻ C7 (ERC-7913 · Lean 4 + Halmos)** | Hash-only (Keccak-256 · Category 1 target) | **~106k** | **258,913** | **3,704 B** (+65 B hybrid) | Default · Model checks |
| SPHINCS⁻ C13 (Verity / Lean 4 verified) | Hash-only (Keccak-256 · Category 1 target) | ~105k–127k | ~265k–290k | 3,688–3,704 B | EF PQ Reference |
| Fireblocks ML-DSA-44 (FIPS 204, Solidity) | Lattice (Module-LWE) | 1,230,000 | ~1.40M+ | 2,420 B | Lattice SOTA (No Precompile) |
| ZKnox ETHFALCON / EPERVIER (Solidity) | Lattice (NTRU) | ~1.8M / ~1.9M | ~2.0M+ | 666 B / 2,202 B | Lattice Alt (EIP-8052 Future) |
| **ZK-ACE v2 · True-ZK STARK** | Hash-only (128-row Blinded Poseidon2) | 3,925,716 | ~4.35M / 6.14M | ~24.4–24.6 KB | Optional Module |
| PSE WHIR (KoalaBear ext4, Solidity) | Hash-only PCS (100b Johnson / 80b) | 5,646,080 / 975,202 | ~5.8M / ~1.15M | ~10–35 KB | Research PCS |
| Legacy ECDSA (secp256k1) | ECDLP (**Broken by Shor**) | ~3,000 | ~95,000 | 65 B | Quantum Vulnerable |
| ZK-ACE v1 (DEPRECATED) | Retired prototype | 10,460,000 | 11.45M–12.50M | 85,248 B | **Unsafe · Retired** |

---

## Architecture

```text
Browser (Strict CSP · Zero innerHTML · Zero External Fonts · Isolated ES Web Worker)
  ├── 24-word BIP-39 mnemonic -> PBKDF2-SHA512 (600,000 iterations)
  │     ├── 64B SPHINCS⁻ C7 seed  -> (sk_seed, dedicated sk_prf, pk_seed) -> idCom = bytes32(pk_seed || pk_root)
  │     └── 32B STARK v2 secret   -> idCom = Poseidon2_8(secret[0..4])
  ├── Counterfactual Vault Address (identical on ETH, Arbitrum, Base, Optimism via CREATE2)
  ├── Fresh pre-sign RPC sync (zkNonce, guardian, authEpoch, paused) + eth_estimateUserOperationGas
  ├── Context-, Epoch-, & Protocol-Bound Authorization:
  │     ├── pqMsg         = keccak256("ZK-ACE:ACCOUNT-OP:v2", account, guardian, authEpoch, userOpHash)
  │     ├── SPHINCS⁻ C7:  H_msg domain 0xFF..FF01 (disjoint from raw ERC-7913 0xFF..FF & EIP-1271 0xFF..FF02)
  │     ├── STARK v2:     128-row CSPRNG-blinded Poseidon2 proof over (idCom, zkNonce, chainId, pqMsg)
  │     └── Optional 2-of-2 ECDSA Guardian: EIP-712 HybridUserOp (eth_signTypedData_v4) appended as 65B ecSig
  └── Bundler -> EntryPoint v0.7 -> ZkAceAccountV2._validateSignature (non-reverting try/catch)
        ├── Active IPqValidator (SphincsC7Validator, PqMultisigValidator or StarkVerifierV2)
        ├── Increments internal zkNonce on success
        └── Executes ETH / ERC-20 / arbitrary DeFi calls (+ 48h Rotation / Upgrade / Quantum Sunset / invalidateSignatures)
```

---

## Project Structure

```text
crates/
  zk-ace-sphincs/        # Pure Keccak-256 SPHINCS⁻ C7 (ZeroizeOnDrop sk_seed+sk_prf, disjoint H_msg, O(A) TreeHash)
  zk-ace-signer/         # Zero-network air-gapped offline CLI signer & M-of-N multisig assembler
  zk-ace-sphincs-wasm/   # 134,440 bytes browser WASM signer (SphincsSession in linear memory)
  zk-ace-stark/          # True-ZK STARK v2 (128-row CSPRNG-blinded Poseidon2, 256-bit secret)
  zk-ace-stark-wasm/     # 613,505 bytes browser WASM prover (exact string u64 witness decoding)

contracts/src/
  IPqValidator.sol             # Modular PQ validator interface
  SphincsC7Validator.sol       # Pure-Yul Keccak-256 SPHINCS⁻ C7 verifier (~106k gas, ERC-7913, disjoint H_msg)
  PqMultisigValidator.sol      # Stateless M-of-N PQ threshold & social-recovery validator (1..16 signers)
  ZkAceSafeGuard.sol           # Immutable Safe v1.3/v1.4/v1.5 PQ ITransactionGuard (0xe6d7a83a, PoP + Cancun TSTORE)
  StarkVerifierV2.sol          # True-ZK STARK v2 verifier (3,925,716 gas, canonical < P, 64 KiB cap, >= 28 unique Q)
  ZkAceAccountV2.sol           # Modular ERC-4337 v0.7 account (EIP-712 2-of-2, authEpoch, executeBatch, self-brick guards)
  ZkAceAccountFactoryV2.sol    # Idempotent deterministic CREATE2 factory
  GoldilocksField.sol          # Goldilocks field arithmetic + F_p[t]/(t^2 - t + 2) quadratic extension
  [StarkVerifier.sol, StarkZkAceAccount.sol, StarkZkAceAccountFactory.sol] # DEPRECATED v1 (do not deploy)

formal/
  lean/ZkAceFormal/            # 56 Lean 4.36.0 theorems (3,543 LOC, 0 sorry, 0 custom axioms): SphincsC7, AccountV2, GoldilocksStarkV2, PqMultisig, SafeGuard, AxiomAudit
  check-correspondence.py      # 37-check automated Solidity/Yul <-> Lean 4 constant & domain sync gate
  verify-all.sh                # One-command reproducible verifier (Lean 4 + #print axioms + sync gate + Halmos 0.3.3 Z3 + Foundry)

sdk/                     # TypeScript SDK for v2 accounts (SPHINCS⁻ C7 + STARK v2 + SafeGuard + M-of-N Multisig + EIP-1193/6963/5792 + ERC-7677)
vault-app/               # Multi-chain Vite + TS vault (4 deps, CSP, zero innerHTML, Air-Gapped Watch-Only, Batch, EIP-1271, ERC-7677)
website/                 # Public site (zkace.io, /scanner.html, /verification.html, /faq.html, /md.html)
scripts/                 # Offline client checks, isolated preview build and SHA-256 manifest comparison
docs/                    # Audit scope (audit-scope.md), verification report (formal-verification.md) & status
```

---

## Universal Deterministic CREATE2 Addresses

Predicted via `0x4e59b44847b379578588920ca78fbf26c0b4956c` (identical on Ethereum, Arbitrum One, Base, and OP Mainnet):

| Contract | Deterministic CREATE2 Address | Expected Runtime Codehash |
|---|---|---|
| `SphincsC7Validator` (ERC-7913) | `0x5509c61adFE7Fe3af7086a8cc3f62189650E1f09` | `0x0d6e4cc1666517f9c4d8debb13935e9ee2cf282a083884064bc8359d654b5b02` |
| `StarkVerifierV2` | `0xC37987EF8ce4C1c76F65AF9E4Ee1bcDF7cC23a6B` | `0x2692f292446cf246102f8ea7acaa6bcb3fe4fe849c8df65e096b4331e4d85c54` |
| `PqMultisigValidator` (M-of-N) | `0xa56De45004c9b331D61ef9b467BB8703321c0488` | `0x2bf4f66edea320e5674a3352e3be1b3fcf8ab47e731a7f83f760e165153ebc10` |
| `ZkAceSafeGuard` (Safe Guard) | `0x16EAb710228C84051Bb1edA6d6E683DFC4A7794D` | `0xe711bfec738d91203d2533dbbb8dc2ef97b1ead367c24f54fc743d60888f7bf0` |
| `ZkAceAccountFactoryV2` | `0xb50fd0d82bACf10554884Cf83280457629a089C4` | `0xad70f27cc4b9c92efcee0ebcef4c81670010381678d2b167859972a7f264cffc` |
| `EntryPoint v0.7` | `0x0000000071727De22E5E9d8BAf0edAc6f37da032` | `0x8db5ff695839d655407cc8490bb7a5d82337a86a6b39c3f0258aa6c3b582fc58` |

Check the five project addresses, runtime hashes and embedded account bytecode offline using the steps below. EntryPoint and the deterministic deployer are external dependencies. The predictions require the same salt, constructor inputs, compiler settings and dependencies. No script should be run against a live chain as part of setup. The deployment utility requires an explicit mode and endpoint. The separate Safe fork test requires explicit fork mode and ARB_FORK_RPC and is outside this offline workflow. Fixture transfers are restricted to loopback Anvil mode.

## Preview workflows and limitations

Start with the [no-funds evaluation and release guide](docs/preview.md). It covers a two-person Safe review, a local vault verifier, interruption recovery and support. Developers can use the [packed SDK example](sdk/README.md) and the [separate testnet CLI in offline mode](docs/testnet-demo.md) without connecting a wallet.

- Back up the network, original account address and credentials together. Creation uses the initial validator, identity, guardian and salt. After a rotation, guardian change or upgrade, use the deployed-address field with the **current** phrase or public signer list on the original network. Phrase import may check the alternate STARK address on the selected verified network. It cannot discover changed construction inputs or search other networks. Unsupported validators require another client.
- Watch-only mode takes public commitments. Keep the new signer set, order and threshold when rotating. Use the offline signer for C7 and multisig requests. By default `zk-ace-signer` enforces English BIP-39 wordlist and SHA-256 checksum validation (pass `--allow-legacy-phrase` to bypass for legacy phrases) and refuses interactive input if it cannot disable terminal echo. English import supports 12, 15, 18, 21 or 24 words. Only the CLI supports the explicit legacy bypass. The displayed summary is supplied by the requester; check the digest, contract, network and counters independently. A signed request or message may be sent to the configured RPC for verification. Clipboard cleanup is best effort.
- Public networks stay locked during preview. The developer exception checks for a loopback RPC reporting Anvil, Hardhat or Ganache, a loopback bundler and an optional loopback paymaster. RPC self-identification cannot prove the endpoint is isolated. Use only disposable local simulations. Settings take effect per tab. Other tabs must reload.
- The vault stores the public UserOp hash per vault and network in tab `sessionStorage` before submission. **Check later** stops waiting. It cannot cancel a submitted operation. Use **Check confirmation** before trying again. A matching operation hash, execution result and transaction hash are required. Lock clears this vault’s pending records. Keep the hash separately before lock or tab closure. Use **Network settings, receipts and support** for a one-time lookup after reopening. If storage is unavailable, only the in-memory lookup survives. Forget only after independently confirming a drop.
- A configured paymaster must return usable sponsorship or the send stops. The host chooses the sponsor. dApp-selected paymaster capabilities are unsupported. Batch import requires encoded calldata for method calls and exact integer wei values.
- SDK preview `0.3.0-preview.1` changes direct `authorizeUserOp` to require the account context. Pass bigint counters in TypeScript and decimal strings for large counters in JSON. `eth_sendTransaction` waits for a transaction hash. `wallet_sendCalls` returns a UserOp identifier for `wallet_getCallsStatus`. Static nonce seeds advance on bundler acceptance. `reconcileDeployment()` checks the receipt and optional code reader. After independently confirming a dropped deployment, `clearPendingDeployment(false)` restores both static nonces. A pending lookup alone does not establish a drop. Use fresh nonce callbacks for shared accounts and reconcile dropped operations before resubmitting. Supply your own consent UI and restrict any configured RPC forwarder. Check [SDK flow tests](sdk/test/flows.test.ts) for examples.
- The scanner produces an informational preview. The SDK has Guard calldata and signing-request helpers. Installation, transaction construction, validator selection and verification of the actual Safe and module configuration are separate integration tasks.

---

## Static preview

Build both roots together. Treat domain mappings as operator decisions. Compare both complete inventories with a separately reviewed manifest before staging. See [the offline guide](docs/preview.md).

---

## Testing & Verification

Run from the repository root with the full source tree and pinned submodules. Use Node 24, npm, Rust 1.100.1 with the wasm32-unknown-unknown target and wasm-bindgen CLI 0.2.116, Python 3.10+ with tarfile data filtering, Lean 4.36.0, Foundry 1.10.1 with Solc 0.8.28 (Prague, via IR, 200 runs), Halmos 0.3.3 and Z3 4.12.6 on PATH. Supply the local compiler through `FOUNDRY_SOLC` if needed. Offline setup needs local toolchains and populated dependency caches. Skip the three npm setup commands when dependencies are already installed.

```bash
npm --prefix sdk ci --offline
npm --prefix vault-app ci --offline
npm --prefix website ci --offline
./formal/verify-all.sh
cargo test --workspace --locked --offline --release -j 2
cargo build --locked --offline --release -j 2 -p zk-ace-signer
cargo check --locked --offline --release -j 2 -p zk-ace-sphincs --no-default-features --lib --target wasm32-unknown-unknown
cargo test --locked --offline --release -j 2 -p zk-ace-sphincs --no-default-features --lib
bash scripts/verify-wasm.sh
npm --prefix sdk run build
npm --prefix sdk run test:types
npm --prefix sdk test -- --maxWorkers=2 --minWorkers=1 --no-cache
npm --prefix vault-app run typecheck
npm --prefix vault-app run verify:offline
npm --prefix vault-app test -- --maxWorkers=2 --no-cache
npm --prefix vault-app run build
npm --prefix website run build
node vault-app/scripts/check-wasm.mjs vault-app/dist
WEBSITE_DIST=website/dist VAULT_DIST=vault-app/dist python3 scripts/check-pages.py
node scripts/check-preview.mjs
python3 -B scripts/test_release_manifest.py
node scripts/release-manifest.mjs --preview
python3 -B scripts/check-sdk-package.py
node vault-app/scripts/testnet-demo.mjs offline
node vault-app/scripts/ledger-vectors.mjs
node scripts/verify-spec-vectors.mjs
```

Build from the repository root. The vault prebuild smoke test needs the public C7 vectors in `contracts/test/fixtures/sphincs/`. `scripts/verify-wasm.sh` uses the locked web bindings, remaps build paths, removes the name section and compares two binaries, two JS files and four declarations. It uses no separate optimizer. Supply a new directory argument to retain generated candidates for review on mismatch. Optional build-time HTTPS RPC/bundler/paymaster overrides for `vault-app` are documented in `vault-app/.env.example`. The tracked source tree and its untracked additions must be reviewed and pinned together.

For isolated builds pass `-- --outDir` and an absolute empty output directory to each Vite build. Set `WEBSITE_DIST` and `VAULT_DIST` to these directories for the page, preview and manifest checks. Pass the vault output path to `check-wasm.mjs`. `scripts/check-preview.mjs` exercises the built scanner and vault trials, worker and landing animation with Node adapters. A real browser test is still needed. `release-manifest.mjs --preview --json` inventories both builds and checks the preview marker and copied assets. Use `--check reviewed-manifest.json` to compare the entire output with an independently reviewed reference. An inventory alone cannot establish source provenance or release approval.

## License

MIT
