# ZK-ACE v2: Post-Quantum Modular EVM Wallets

**Public preview release.** The public Lean suite contains 41 v2 theorems;
the original 42-result internal report also includes a retired v1 regression.
Neither the proofs nor the testnet demo are an independent security audit.

ZK-ACE v2 is a modular **ERC-4337 v0.7** post-quantum smart account that replaces ECDSA wallet authorization with **pure hash-based cryptography** — zero elliptic curves, zero pairings, zero trusted setup.

- **Default Validator — SPHINCS⁻ C7 (ERC-7913 + IPqValidator):** Stateless **NIST PQ Category 1** (128-bit classical / 64-bit Grover query depth, matching FIPS 205 `SLH-DSA-128` & AES-128) pure Keccak-256 signatures (`WOTS+C`/`FORS+C`, dedicated zeroized `sk_prf`, pairwise-disjoint `H_msg` protocol domains). Implements finalized Ethereum **ERC-7913** (`0x024ad318`), verifying in **~106k gas** (**258,913 gas** full EntryPoint v0.7 `handleOps`, **3,704 B** signature, **141 KB** WASM).
- **Optional 2-of-2 EIP-712 Hybrid Guardian, `authEpoch` & Quantum Sunset:** Pair your PQ root with a hardware wallet signing human-readable **EIP-712** typed data (`guardian != address(0)`, `eth_signTypedData_v4` packed as `pqSig || ecSig(65 B)`) to defend against *both* browser malware and future quantum computers simultaneously, then sunset back to Pure PQ (`guardian = address(0)`) via a 48-hour timelock on the exact same vault address. A monotonic Slot-0 **`authEpoch`** (auto-bumped on rotation/upgrade/guardian confirmation or explicit `invalidateSignatures()`) permanently invalidates any pre-harvested PQ EIP-1271 or future-nonce UserOp signatures.
- **M-of-N Post-Quantum Multisig & Social Recovery (`PqMultisigValidator`) + Air-Gapped Cold Storage (`zk-ace-signer`):** Stateless `IPqValidator` supporting up to 16 independent SPHINCS⁻ C7 signers (e.g., 2-of-3 social recovery or 3-of-5 treasury, zero elliptic curves, zero changes to `ZkAceAccountV2`). Pair with the zero-network offline CLI signer [`crates/zk-ace-signer`](crates/zk-ace-signer/) and Watch-Only Vault Mode so **PQ private keys never touch an online browser**.
- **Formally Verified (Two Layers + Sync Gate + Stateful V2 Invariants):** **42 Lean 4.36.0 theorems** (2,830 LOC, zero `sorry`, zero `native_decide`, zero custom axioms — verified by kernel `#print axioms`) + **25-check automated Source-to-Model Sync Gate** (`formal/check-correspondence.py`) + **20/20 Halmos 0.3.3 + Z3 symbolic EVM bytecode proofs** directly on compiled Cancun Solc 0.8.28 bytecode + **128,000-call stateful Foundry invariant fuzzing** on unmodified `ZkAceAccountV2`. See [`docs/formal-verification.md`](docs/formal-verification.md), [`docs/audit-scope.md`](docs/audit-scope.md), and `./formal/verify-all.sh`.
- **Optional Research Validator — True-ZK STARK v2:** 128-row CSPRNG-blinded Poseidon2 AIR over Goldilocks with full 256-bit secrets, canonical 8-byte packing, 64 KiB proof-size DoS cap, ≥ 28 unique-query floor, non-reverting `_drawExt`, radix-4 FRI folding, and deduplicated batch Merkle proofs (**3,925,716 gas**, **~24.4–24.6 KB** proof, **793 KB** WASM).
- **Future-Proof Modularity, dApp Standards & Browser Hardening:** `ZkAceAccountV2` supports **48-hour timelocked `IPqValidator` upgrades**, **arbitrary DeFi `execute()` & atomic `executeBatch(Call[])`** (with Safe Transaction Builder JSON import), **ERC-7677 Paymaster sponsorship**, **EIP-1271 signing**, **EIP-1193 + EIP-5792 (`wallet_sendCalls`) + EIP-6963 SDK provider**, **full ERC-165**, and **identical deterministic CREATE2 addresses** across Ethereum, Arbitrum One, Base, and OP Mainnet. The vault UI enforces strict CSP, zero `innerHTML`, zero external font requests, 15-minute idle auto-lock, 45-second clipboard auto-clear, and fresh pre-sign on-chain sync.

Based on [ZK-ACE: Identity-Centric Zero-Knowledge Authorization for Post-Quantum Blockchain Systems](https://arxiv.org/abs/2603.07974v2) (Wang, 2026) and the Ethereum Foundation PQ team's SPHINCS⁻ C7 construction.

**Website:** [zkace.io](https://zkace.io) | **App:** [vault.zkace.io](https://vault.zkace.io) | **Formal Proofs:** [zkace.io/verification.html](https://zkace.io/verification.html) | **FAQ:** [zkace.io/faq.html](https://zkace.io/faq.html) | **Audit Postmortem:** [`docs/security-audit-v1-to-v2.md`](docs/security-audit-v1-to-v2.md) | **FV Report:** [`docs/formal-verification.md`](docs/formal-verification.md)

> **Security & Network Status (Preview Only · Pre-Audit):** All critical v1 vulnerabilities documented in [`docs/security-audit-v1-to-v2.md`](docs/security-audit-v1-to-v2.md) and all v2 adversarial audit hardenings are fixed and regression-tested, and earlier May 2026 v1 deployments are **DEPRECATED AND UNSAFE**. **ZK-ACE v2 contracts are NOT yet deployed on Ethereum, Arbitrum One, Base, or OP Mainnet** — all four mainnet networks are **Preview Only** and the vault app verifies contract bytecode by read-only RPC, failing closed (hiding deposit addresses, QR codes, Receive, and Send) until verified on-chain. ZK-ACE v2 remains **pre-audit** software; do not send real funds.

---

## 2026 Post-Quantum EVM Benchmarks

| Scheme | Hardness Assumption | Verify Gas | Full `handleOps` Gas | Payload Size | Status |
|---|---|---|---|---|---|
| **ZK-ACE v2 · SPHINCS⁻ C7 (ERC-7913 · Lean 4 + Halmos)** | Hash-only (Keccak-256 · NIST Cat-1 PQ) | **~106k** | **258,913** | **3,704 B** (+65 B hybrid) | Default · Formally Verified |
| SPHINCS⁻ C13 (Verity / Lean 4 verified) | Hash-only (Keccak-256 · NIST Cat-1 PQ) | ~105k–127k | ~265k–290k | 3,688–3,704 B | EF PQ Reference |
| Fireblocks ML-DSA-44 (FIPS 204, Solidity) | Lattice (Module-LWE) | 1,230,000 | ~1.40M+ | 2,420 B | Lattice SOTA (No Precompile) |
| ZKnox ETHFALCON / EPERVIER (Solidity) | Lattice (NTRU) | ~1.8M / ~1.9M | ~2.0M+ | 666 B / 2,202 B | Lattice Alt (EIP-8052 Future) |
| **ZK-ACE v2 · True-ZK STARK** | Hash-only (128-row Blinded Poseidon2) | 3,925,716 | ~4.35M / 6.14M | ~24.4–24.6 KB | Optional Module |
| PSE WHIR (KoalaBear ext4, Solidity) | Hash-only PCS (100b Johnson / 80b) | 5,646,080 / 975,202 | ~5.8M / ~1.15M | ~10–35 KB | Research PCS |
| Legacy ECDSA (secp256k1) | ECDLP (**Broken by Shor**) | ~3,000 | ~95,000 | 65 B | Quantum Vulnerable |
| ZK-ACE v1 (DEPRECATED) | Broken non-ZK STARK + CRT bug | 10,460,000 | 11.45M–12.50M | 85,248 B | **Unsafe · Retired** |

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
  │     └── Optional 2-of-2 HW Guardian: EIP-712 HybridUserOp (eth_signTypedData_v4) appended as 65B ecSig
  └── Bundler -> EntryPoint v0.7 -> ZkAceAccountV2._validateSignature (non-reverting try/catch)
        ├── Active IPqValidator (SphincsC7Validator or StarkVerifierV2)
        ├── Increments internal zkNonce on success
        └── Executes ETH / ERC-20 / arbitrary DeFi calls (+ 48h Rotation / Upgrade / Quantum Sunset / invalidateSignatures)
```

---

## Project Structure

```text
crates/
  zk-ace-sphincs/        # Pure Keccak-256 SPHINCS⁻ C7 (ZeroizeOnDrop sk_seed+sk_prf, disjoint H_msg, O(A) TreeHash)
  zk-ace-signer/         # Zero-network air-gapped offline CLI signer & M-of-N multisig assembler
  zk-ace-sphincs-wasm/   # 141 KB browser WASM signer (SphincsSession in linear memory)
  zk-ace-stark/          # True-ZK STARK v2 (128-row CSPRNG-blinded Poseidon2, 256-bit secret)
  zk-ace-stark-wasm/     # 793 KB browser WASM prover (exact string u64 witness decoding)

contracts/src/
  IPqValidator.sol             # Modular PQ validator interface
  SphincsC7Validator.sol       # Pure-Yul Keccak-256 SPHINCS⁻ C7 verifier (~106k gas, ERC-7913, disjoint H_msg)
  PqMultisigValidator.sol      # Stateless M-of-N PQ threshold & social-recovery validator (1..16 signers)
  StarkVerifierV2.sol          # True-ZK STARK v2 verifier (3,925,716 gas, canonical < P, 64 KiB cap, >= 28 unique Q)
  ZkAceAccountV2.sol           # Modular ERC-4337 v0.7 account (EIP-712 2-of-2, authEpoch, executeBatch, self-brick guards)
  ZkAceAccountFactoryV2.sol    # Idempotent deterministic CREATE2 factory
  GoldilocksField.sol          # Goldilocks field arithmetic + F_p[t]/(t^2 - t + 2) quadratic extension
  [StarkVerifier.sol, StarkZkAceAccount.sol, StarkZkAceAccountFactory.sol] # DEPRECATED v1 (do not deploy)

formal/
  lean/ZkAceFormal/            # 42 Lean 4.36.0 theorems (2,830 LOC, 0 sorry, 0 custom axioms): SphincsC7, AccountV2, GoldilocksStarkV2, PqMultisig, AxiomAudit
  check-correspondence.py      # 25-check automated Solidity/Yul <-> Lean 4 constant & domain sync gate
  verify-all.sh                # One-command reproducible verifier (Lean 4 + #print axioms + sync gate + Halmos 0.3.3 Z3 + Foundry)

sdk/                     # TypeScript SDK v2 (SPHINCS⁻ C7 + STARK v2 + M-of-N Multisig + EIP-1193/6963/5792 + ERC-7677 Paymaster)
vault-app/               # Multi-chain Vite + TS vault (4 deps, CSP, zero innerHTML, Air-Gapped Watch-Only, Batch, EIP-1271, ERC-7677)
website/                 # Public site (zkace.io, /verification.html, /faq.html, /md.html)
scripts/                 # Local preview server + deterministic SHA-256 release-manifest generator
docs/                    # Audit scope (audit-scope.md), v1->v2 postmortem, FV certificate (formal-verification.md) & status
```

---

## Universal Deterministic CREATE2 Addresses

Expected addresses via `0x4e59b44847b379578588920ca78fbf26c0b4956c`. An address prediction is not a live deployment:

| Contract | Deterministic CREATE2 Address | Expected Runtime Codehash |
|---|---|---|
| `SphincsC7Validator` (ERC-7913) | `0x5509c61adFE7Fe3af7086a8cc3f62189650E1f09` | `0x0d6e4cc1666517f9c4d8debb13935e9ee2cf282a083884064bc8359d654b5b02` |
| `StarkVerifierV2` | `0xC37987EF8ce4C1c76F65AF9E4Ee1bcDF7cC23a6B` | `0x2692f292446cf246102f8ea7acaa6bcb3fe4fe849c8df65e096b4331e4d85c54` |
| `PqMultisigValidator` (M-of-N) | `0xa56De45004c9b331D61ef9b467BB8703321c0488` | `0x2bf4f66edea320e5674a3352e3be1b3fcf8ab47e731a7f83f760e165153ebc10` |
| `ZkAceAccountFactoryV2` | `0xb50fd0d82bACf10554884Cf83280457629a089C4` | `0xad70f27cc4b9c92efcee0ebcef4c81670010381678d2b167859972a7f264cffc` |
| `EntryPoint v0.7` | `0x0000000071727De22E5E9d8BAf0edAc6f37da032` | `0x8db5ff695839d655407cc8490bb7a5d82337a86a6b39c3f0258aa6c3b582fc58` |

For testnet deployment and a real post-quantum UserOperation, see the
[testnet demo guide](docs/testnet-demo.md). A read-only availability check needs no private key:

```bash
node vault-app/scripts/testnet-demo.mjs check arbitrum
```

---

## Hosting & Deployment Surfaces

| Surface | Vercel Project | Production Domains | Source | Output |
|---|---|---|---|---|
| Public site | `zkace` (`prj_kEfPS2rToItQ7vvPzcn6YRxOQKOQ`) | `zkace.io`, `www.zkace.io`, `zkace.vercel.app` | `website/` | `website/dist` |
| Vault app | `zkace-vault` (`prj_FQOj4LQIskOlKTKgYbvX9eXt3052`) | `vault.zkace.io`, `zkace-vault.vercel.app` | `vault-app/` | `vault-app/dist` |

---

## Testing & Verification

```bash
# Formal verification (42 Lean 4 theorems + #print axioms zero-axiom gate + 25-check sync gate + 20/20 Halmos Z3 Cancun bytecode proofs + Foundry incl. 128k-call v2 invariants)
./formal/verify-all.sh

# Rust, Air-Gapped Signer & WASM crates (36 tests)
cargo test --workspace --release

# TypeScript SDK (build + 10 Vitest tests incl. EIP-1193/6963/5792, M-of-N multisig, EIP-1271 & ERC-7677 Paymaster)
cd sdk && npm run build && npm test -- --run

# Vault app & public site production builds + 13 fail-closed, CSP/zero-innerHTML & CREATE2 tests + SHA-256 manifest
cd vault-app && npx tsc --noEmit && npm test && npm run build
cd website && npm run build
node scripts/release-manifest.mjs
```

## License

MIT
