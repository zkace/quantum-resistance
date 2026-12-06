//! SPHINCS- C7 parameter constants (FIPS 205 §4.2 ADRS + Keccak-256).
//!
//! Parameters: WOTS+C / FORS+C, h=24, d=2, a=16, k=8, w=8, l=43, target_sum=151.
//! - Security: NIST PQ Category 1 (128-bit classical / 64-bit Grover query depth, matching
//!   FIPS 205 SLH-DSA-128 & AES-128); recommended up to ~2^15 (32,768) signatures before rotation.
//! - Signature size: 3,704 bytes.
//! - Public key size: 32 bytes (16-byte pkSeed || 16-byte pkRoot).
//! - EVM verify gas: ~96k-104k gas (native Keccak-256).

pub const N: usize = 16; // 128-bit hash nodes
pub const H: usize = 24; // Total hypertree height (2^24 leaves)
pub const D: usize = 2; // Hypertree layers
pub const SUBTREE_H: usize = 12; // H / D = 12 (4,096 leaves per subtree)
pub const SUBTREE_LEAVES: usize = 1 << SUBTREE_H;
pub const A: usize = 16; // FORS tree height (65,536 leaves per tree)
pub const FORS_LEAVES: usize = 1 << A;
pub const K: usize = 8; // 7 normal FORS trees + 1 forced-zero tree
pub const W: usize = 8; // Winternitz base (chains of length 7)
pub const LOG_W: usize = 3; // Bits per base-w digit
pub const L: usize = 43; // ceil(128 / 3) = 43 WOTS+C chains
pub const TARGET_SUM: usize = 151; // WOTS+C digit sum constraint
pub const W_MASK: u64 = 0x7;

// Signature byte offsets
pub const FORS_START: usize = N; // 16
pub const AUTH_START: usize = N + K * N; // 16 + 128 = 144
pub const HT_START: usize = AUTH_START + (K - 1) * A * N; // 144 + 7*16*16 = 1936
pub const LAYER_SIZE: usize = L * N + 4 + SUBTREE_H * N; // 688 + 4 + 192 = 884
pub const SIG_SIZE: usize = HT_START + D * LAYER_SIZE; // 1936 + 1768 = 3704

// Domain separation prefixes (must match SphincsC7Validator.sol exactly!)
pub const USEROP_DOMAIN_TAG: &[u8] = b"ZK-ACE:SPHINCS-C7:v2";
pub const EIP1271_DOMAIN_TAG: &[u8] = b"ZK-ACE:EIP1271:SPHINCS-C7:v2";
pub const KDF_SALT_V2: &[u8] = b"ZK-ACE-SPHINCS-C7-v2";
pub const KDF_ITERATIONS: u32 = 600_000;

// Disjoint 32-byte H_msg domain separator words (mstore(0x80, ...)):
// Prevents cross-protocol signature confusion between raw/ERC-7913, UserOp, and EIP-1271.
pub const HMSG_DOMAIN_RAW: [u8; 32] = [0xFF; 32];
pub const HMSG_DOMAIN_USEROP: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01,
];
pub const HMSG_DOMAIN_EIP1271: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02,
];
