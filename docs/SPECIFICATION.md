# ZK-ACE v2 Protocol Specification (Preview)

- **Version:** `2.0-preview`
- **Status:** Pre-audit preview specification. No live mainnet custody is authorized prior to independent security audits.
- **License:** MIT (see [`LICENSE`](../LICENSE))
- **Conformance Vectors:** [`docs/zkace-v2-vectors.json`](zkace-v2-vectors.json) (verify with `node scripts/verify-spec-vectors.mjs`)

This specification defines the wire formats, cryptographic domain separations, state-transition rules, and off-chain signing envelopes required to build an independent, interoperable implementation of ZK-ACE v2.

---

## 1. Conventions & Primitives

- All multi-byte integers are unsigned big-endian unless explicitly stated otherwise.
- `Keccak256(x)` denotes original Ethereum Keccak-256 (padding `0x01`, **not** NIST SHA3-256).
- `abi.encodePacked(...)` denotes Solidity tightly packed byte concatenation (addresses = 20 bytes, `uint8` = 1 byte, `uint64` = 8 bytes, `uint256` = 32 bytes, `bytes32` = 32 bytes, ASCII strings = raw UTF-8 bytes without length prefix).
- `abi.encode(...)` denotes standard Solidity ABI 32-byte word encoding.
- `ZERO_ADDRESS = 0x0000000000000000000000000000000000000000`.

---

## 2. SPHINCS⁻ C7 EVM Profile (`SphincsC7Validator`)

### 2.1 Parameters

| Parameter | Value | Meaning |
|---|---|---|
| Hash | `Keccak256` | Truncated to top `n` bytes (left-aligned in 32-byte EVM words) |
| `n` | `16` bytes (`128` bits) | Security parameter (Category 1 design target; rotate after ≤ `2^15` signatures) |
| `h` | `24` | Total hypertree height (`2^24` leaves) |
| `d` | `2` | Hypertree layers (`subtree_h = h / d = 12`, `4,096` leaves per subtree) |
| `a` | `16` | FORS tree height (`2^16` leaves per FORS tree) |
| `k` | `8` | FORS trees (`7` standard trees + `1` forced-zero FORS+C tree) |
| `w` | `8` | Winternitz base (`log2(w) = 3` bits per digit) |
| `l` | `43` | WOTS+C chain count (`43 × 3 = 129` bits) |
| `swn` | `151` | WOTS+C required base-8 digit sum (`∑_{i=0}^{42} d_i == 151`) |
| `SIG_SIZE` | `3,704` bytes | Exact fixed signature length |

### 2.2 Commitment & Public Key Encoding (32 bytes)

A SPHINCS⁻ C7 identity commitment (also the ERC-7913 `key`) packs `pkSeed` and `pkRoot` into one 32-byte word:

```text
commitment = pkSeed[0..16) || pkRoot[0..16)
```

Canonical validity (`isValidCommitment`): **both** 16-byte halves MUST be non-zero (`pkSeed != 0^16` AND `pkRoot != 0^16`).

### 2.3 Pairwise-Disjoint `H_msg` Protocol Domains

Every verification path hashes a 160-byte (5-word) `H_msg` preimage:

```text
H_msg = Keccak256(
  (pkSeed || 0^16) ||
  (pkRoot || 0^16) ||
  (R      || 0^16) ||
  domainMsg        ||   // 32-byte message or domain-scoped hash
  hmsgDomain            // 32-byte protocol domain tag below
)
```

| Path | `domainMsg` (32 bytes) | `hmsgDomain` (32 bytes) |
|---|---|---|
| Raw / ERC-7913 (`verify(bytes,bytes32,bytes)`) | `hash` | `0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF` |
| Account / Guard UserOp (`verify(...)`) | `Keccak256("ZK-ACE:SPHINCS-C7:v2" \|\| uint256(chainId) \|\| uint256(zkNonce) \|\| messageHash)` | `0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF01` |
| Account EIP-1271 (`verifyEip1271(...)`) | `Keccak256("ZK-ACE:EIP1271:SPHINCS-C7:v2" \|\| uint256(chainId) \|\| address(account) \|\| digest)` | `0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF02` |

### 2.4 Signature Wire Layout (`3,704` bytes)

```text
Offset       Length   Field
0            16       R (16-byte randomizer)
16           128      FORS secret values: 8 × 16 bytes (trees 0..7)
144          1,792    FORS auth paths: 7 × (16 × 16 bytes) for trees 0..6 (tree 7 has forced index 0 and no auth path)
1,936        884      Hypertree layer 0: WOTS sig (43 × 16 = 688 B) || count (uint32 BE = 4 B) || Merkle auth (12 × 16 = 192 B)
2,820        884      Hypertree layer 1: WOTS sig (43 × 16 = 688 B) || count (uint32 BE = 4 B) || Merkle auth (12 × 16 = 192 B)
Total: 3,704 bytes
```

### 2.5 FIPS 205 §4.2 ADRS Bit-Packing (256-bit EVM word)

```text
ADRS = (layer << 224) | (tree << 128) | (type << 96) | (kp << 64) | (f4 << 32) | f5
```

- `type` constants: `WOTS_HASH = 0`, `WOTS_PK = 1`, `TREE = 2`, `FORS_TREE = 3`, `FORS_ROOTS = 4`.
- `htIdx = (H_msg >> 128) & 0xFFFFFF`; FORS+C requires `((H_msg >> 112) & 0xFFFF) == 0` (forced-zero index on tree 7).
- Each hypertree layer computes `d = Keccak256((pkSeed || 0^16) || wotsAdrs || (currentNode || 0^16) || uint256(count))` and requires the sum of the 43 low 3-bit digits (`(d >> (3*i)) & 7`, `i = 0..42`) to equal `151`.
- ERC-7913 `verify(bytes key, bytes32 hash, bytes signature)` returns `0x024ad318` on valid verification and `0xffffffff` on any failure (never reverts).

---

## 3. Modular Smart Account (`ZkAceAccountV2`)

### 3.1 Authorization Domains

- **PQ UserOp message:**
  ```text
  pqUserOpMsg = Keccak256(abi.encodePacked(
    "ZK-ACE:ACCOUNT-OP:v2", address(account), address(guardian), uint64(authEpoch), bytes32(userOpHash)
  ))
  ```
- **PQ EIP-1271 message:**
  ```text
  pqEip1271Msg = Keccak256(abi.encodePacked(
    "ZK-ACE:ACCOUNT-1271:v2", address(guardian), uint64(authEpoch), bytes32(hash)
  ))
  ```
- **EIP-712 2-of-2 Hybrid Guardian Domain (`guardian != ZERO_ADDRESS`):**
  - `EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)` with `name = "ZK-ACE Vault"`, `version = "2"`, `verifyingContract = address(account)`.
  - `HybridUserOp(bytes32 userOpHash,uint256 zkNonce,uint64 authEpoch)`
  - `HybridEip1271(bytes32 hash,uint64 authEpoch)`
  - Hybrid signature packing: `signature = pqSig || ecSig`, where `ecSig` is 65 bytes `(r || s || v)` with EIP-2 low-`s` (`1 <= s <= secp256k1n / 2`) and `v ∈ {27, 28}`.

### 3.2 Lifecycle & Timelock Rules

- `TIMELOCK_DELAY = 172,800` seconds (48 hours) applies to identity rotation, validator upgrades, and guardian updates (including Quantum Sunset to `ZERO_ADDRESS`).
- Every confirmed rotation, validator upgrade, guardian update, or explicit `invalidateSignatures()` increments `authEpoch` by `+1`.
- While `paused == true`, execution, all `confirm*` transitions, and `isValidSignature` are rejected (`0xffffffff`), while `setPaused(false)`, `invalidateSignatures()`, and all `cancel*` calls remain permitted via EntryPoint.
- Validation never reverts on invalid signatures; failed `_validateSignature` returns `1` (`SIG_VALIDATION_FAILED`) without incrementing `zkNonce`.

---

## 4. M-of-N Post-Quantum Multisig (`PqMultisigValidator`)

- **Commitment (`1 <= M <= N <= 16`, strictly ascending valid `baseValidator` commitments):**
  ```text
  multisigIdCom = Keccak256(abi.encodePacked(
    "ZK-ACE:PQ-MULTISIG:v1", uint8(M), uint8(N), sortedCommitments[0], ..., sortedCommitments[N-1]
  ))
  ```
- **Sub-message domains (prevents 1-of-1 ↔ M-of-N cross-vault replay):**
  - UserOp: `Keccak256(abi.encodePacked("ZK-ACE:PQ-MSIG-OP:v1", bytes32(multisigIdCom), bytes32(messageHash)))`
  - EIP-1271: `Keccak256(abi.encodePacked("ZK-ACE:PQ-MSIG-1271:v1", bytes32(multisigIdCom), bytes32(digest)))`
- **Zero-copy signature wire layout (`2 + 32*N + M + M*sigSize` bytes):**
  ```text
  [0]                      uint8 M (threshold)
  [1]                      uint8 N (signer count, 1 <= M <= N <= 16)
  [2 .. 2+32N)             bytes32[N] sortedCommitments (strictly ascending)
  [2+32N .. 2+32N+M)       uint8[M]   signerIndices (strictly ascending, each < N)
  [2+32N+M .. end)         M * sigSize raw baseValidator signatures (non-short-circuiting)
  ```

---

## 5. Safe Transaction Guard (`ZkAceSafeGuard`)

- Implements Safe `ITransactionGuard` (ERC-165 interface `0xe6d7a83a`) targeting Safe v1.3.0 / v1.4.1 / v1.5.0.
- **Proof-of-Possession digest (signed at counter `zkNonce = uint256(nextEpoch)`):**
  ```text
  popMsg = Keccak256(abi.encodePacked(
    "ZK-ACE:SAFE-POP:v1", uint256(chainId), address(guard), address(safe), uint64(nextEpoch), address(validator), bytes32(idCom)
  ))
  ```
- **Transaction approval digest (signed at counter `zkNonce = uint256(pqEpoch)`):**
  ```text
  approveMsg = Keccak256(abi.encodePacked(
    "ZK-ACE:SAFE-GUARD:v1", uint256(chainId), address(guard), address(safe), uint64(pqEpoch), bytes32(safeTxHash)
  ))
  ```
- **Cancun transient approval slot (`approveAndExec`):**
  ```text
  tSlot = Keccak256(abi.encode(Keccak256("ZK-ACE:SAFE-TSTORE:v1"), address(safe), uint64(pqEpoch), bytes32(safeTxHash)))
  ```
- **Safe module boundary:** In Safe v1.3.0 and v1.4.1, `ModuleManager.execTransactionFromModule` does **not** invoke `TransactionGuard`. Enabled modules MUST be audited, removed, or separately guarded.

---

## 6. Off-Chain Key Derivation & Signing Envelopes

- **Key derivation (BIP-39 phrase → SPHINCS⁻ C7 64-byte seed):**
  - Validate English BIP-39 wordlist and SHA-256 checksum (12, 15, 18, 21, or 24 words).
  - `seed64 = PBKDF2-HMAC-SHA512(password = normalizedMnemonic, salt = "ZK-ACE-SPHINCS-C7-v2", iterations = 600_000, dkLen = 64)`.
  - Partition `seed64` into `sk_seed = seed64[0..16)`, `sk_prf = seed64[16..32)`, `pk_seed = seed64[32..48)` (remaining bytes reserved).
- **Offline request schema (`zkace-signing-request/2`):**
  - JSON object with `"schema": "zkace-signing-request/2"`, `"kind"` ∈ `{"userop", "eip1271", "safeguard-pop", "safeguard-approve"}`, integer `"chainId"`, checksummed addresses, and decimal-string `uint64`/`uint256` counters (`"zkNonce"`, `"authEpoch"`).
  - Air-gapped inspection (`zk-ace-signer inspect-request`) emits `"schema": "zkace-request-inspection/1"` with `"signed": false` and the exact derived `"signerInput"` digest.

---

## 7. Universal Deterministic CREATE2 Predictions

Predicted via Nick's deployer (`0x4e59b44847b379578588920ca78fbf26c0b4956c`) with Solc `0.8.28` (`evm_version = prague`, `via_ir = true`, `optimizer_runs = 200`):

| Contract | CREATE2 Salt | Predicted Address | Expected Runtime Codehash |
|---|---|---|---|
| `SphincsC7Validator` | `Keccak256("ZK-ACE:v2:SphincsC7Validator")` | `0x5509c61adFE7Fe3af7086a8cc3f62189650E1f09` | `0x0d6e4cc1666517f9c4d8debb13935e9ee2cf282a083884064bc8359d654b5b02` |
| `StarkVerifierV2` | `Keccak256("ZK-ACE:v2:StarkVerifierV2")` | `0xC37987EF8ce4C1c76F65AF9E4Ee1bcDF7cC23a6B` | `0x2692f292446cf246102f8ea7acaa6bcb3fe4fe849c8df65e096b4331e4d85c54` |
| `PqMultisigValidator` | `Keccak256("ZK-ACE:v2:PqMultisigValidator")` | `0xa56De45004c9b331D61ef9b467BB8703321c0488` | `0x2bf4f66edea320e5674a3352e3be1b3fcf8ab47e731a7f83f760e165153ebc10` |
| `ZkAceSafeGuard` | `Keccak256("ZK-ACE:v2:ZkAceSafeGuard")` | `0x16EAb710228C84051Bb1edA6d6E683DFC4A7794D` | `0xe711bfec738d91203d2533dbbb8dc2ef97b1ead367c24f54fc743d60888f7bf0` |
| `ZkAceAccountFactoryV2` | `Keccak256("ZK-ACE:v2:ZkAceAccountFactoryV2")` | `0xb50fd0d82bACf10554884Cf83280457629a089C4` | `0xad70f27cc4b9c92efcee0ebcef4c81670010381678d2b167859972a7f264cffc` |
