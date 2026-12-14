#!/usr/bin/env python3
"""
ZK-ACE v2 — Automated Solidity/Yul <-> Lean 4 Source-to-Model Correspondence Gate
===============================================================================
Checks selected literal values and source patterns. This is a drift detector,
not a proof that Solidity refines the Lean models.
"""

from pathlib import Path
import re
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent
SOL_DIR = REPO_ROOT / "contracts" / "src"
LEAN_DIR = REPO_ROOT / "formal" / "lean" / "ZkAceFormal"


def read(path: Path) -> str:
    text = path.read_text(encoding="utf-8")
    # Ignore documentation and commented-out code when checking definitions.
    if path.suffix == ".sol":
        return re.sub(r"//[^\n]*|/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"--[^\n]*|/-.*?-/", "", text, flags=re.S)


def must_match(text: str, pattern: str, label: str, errors: list[str]) -> str | None:
    m = re.search(pattern, text, re.MULTILINE)
    if not m:
        errors.append(f"MISSING in {label}: pattern {pattern!r}")
        return None
    return m.group(1) if m.lastindex else m.group(0)


def norm_hex(s: str) -> int:
    return int(s.replace("_", ""), 16)


def norm_int(s: str) -> int:
    return int(s.replace("_", ""), 0)


def main() -> int:
    errors: list[str] = []
    checks = 0

    def eq(name: str, a, b):
        nonlocal checks
        checks += 1
        if a != b:
            errors.append(f"MISMATCH [{name}]: Solidity={a!r} != Lean4={b!r}")

    # ── 1. SphincsC7Validator.sol <-> SphincsC7.lean ──────────────────────────
    sol_sphincs = read(SOL_DIR / "SphincsC7Validator.sol")
    lean_sphincs = read(LEAN_DIR / "SphincsC7.lean")

    eq("SPHINCS.SIG_SIZE",
       norm_int(must_match(sol_sphincs, r"SIG_SIZE\s*=\s*(\d+)\s*;", "SphincsC7Validator.sol", errors) or "0"),
       norm_int(must_match(lean_sphincs, r"def SIG_SIZE\s*:\s*Nat\s*:=\s*(\d+)[ \t]*$", "SphincsC7.lean", errors) or "0"))

    for name in ("HMSG_DOMAIN_RAW", "HMSG_DOMAIN_USEROP", "HMSG_DOMAIN_EIP1271"):
        sv = must_match(sol_sphincs, rf"{name}\s*=\s*(0x[0-9a-fA-F]+)\s*;", f"SphincsC7Validator.sol:{name}", errors)
        lv = must_match(lean_sphincs, rf"def {name}\s*:\s*BitVec 256\s*:=\s*BitVec\.ofNat 256\s+(0x[0-9a-fA-F]+)[ \t]*$", f"SphincsC7.lean:{name}", errors)
        if sv and lv:
            eq(f"SPHINCS.{name}", norm_hex(sv), norm_hex(lv))

    # SWAR constants in Yul vs Lean 4
    swar_pairs = [
        ("MASK_129", r"and\(d,\s*(0x[0-9a-fA-F]+)\)", r"def MASK_129\s*:\s*Nat\s*:=\s*(0x[0-9a-fA-F]+)[ \t]*$"),
        ("MASK_S1",  r"and\(digitSum,\s*(0x1C7[0-9a-fA-F]+)\)", r"def MASK_S1\s*:\s*Nat\s*:=\s*(0x[0-9a-fA-F]+)[ \t]*$"),
        ("MASK_S2",  r"and\(digitSum,\s*(0x3F0[0-9a-fA-F]+)\)", r"def MASK_S2\s*:\s*Nat\s*:=\s*(0x[0-9a-fA-F]+)[ \t]*$"),
        ("MUL_PACK", r"mul\(digitSum,\s*(0x[0-9a-fA-F]+)\)", r"def MUL_PACK\s*:\s*Nat\s*:=\s*(0x[0-9a-fA-F]+)[ \t]*$"),
    ]
    for label, spat, lpat in swar_pairs:
        sv = must_match(sol_sphincs, spat, f"SphincsC7Validator.sol:{label}", errors)
        lv = must_match(lean_sphincs, lpat, f"SphincsC7.lean:{label}", errors)
        if sv and lv:
            eq(f"SPHINCS.{label}", norm_hex(sv), norm_hex(lv))

    # Target sum
    sv_ts = must_match(sol_sphincs, r"eq\(digitSum,\s*(\d+)\)", "SphincsC7Validator.sol:TARGET_SUM", errors)
    lv_ts = must_match(lean_sphincs, r"def TARGET_SUM\s*:\s*Nat\s*:=\s*(\d+)[ \t]*$", "SphincsC7.lean:TARGET_SUM", errors)
    if sv_ts and lv_ts:
        eq("SPHINCS.TARGET_SUM", norm_int(sv_ts), norm_int(lv_ts))

    # ── 2. ZkAceAccountV2.sol <-> AccountV2.lean ──────────────────────────────
    sol_acct = read(SOL_DIR / "ZkAceAccountV2.sol")
    lean_acct = read(LEAN_DIR / "AccountV2.lean")

    must_match(sol_acct, r"TIMELOCK_DELAY\s*=\s*2 days\s*;", "ZkAceAccountV2.sol:TIMELOCK_DELAY", errors)
    eq("ACCOUNT.TIMELOCK_DELAY", 2 * 86400,
       norm_int(must_match(lean_acct, r"def TIMELOCK_DELAY\s*:\s*Nat\s*:=\s*(\d+)[ \t]*$", "AccountV2.lean", errors) or "0"))

    eq("ACCOUNT.ECDSA_SIG_LEN",
       norm_int(must_match(sol_acct, r"_ECDSA_SIG_LEN\s*=\s*(\d+)\s*;", "ZkAceAccountV2.sol", errors) or "0"),
       norm_int(must_match(lean_acct, r"def ECDSA_SIG_LEN\s*:\s*Nat\s*:=\s*(\d+)[ \t]*$", "AccountV2.lean", errors) or "0"))

    eq("ACCOUNT.EIP1271_MAGIC",
       norm_hex(must_match(sol_acct, r"_EIP1271_MAGIC_VALUE\s*=\s*(0x[0-9a-fA-F]+)\s*;", "ZkAceAccountV2.sol", errors) or "0"),
       norm_hex(must_match(lean_acct, r"def EIP1271_MAGIC\s*:\s*Nat\s*:=\s*(0x[0-9a-fA-F]+)[ \t]*$", "AccountV2.lean", errors) or "0"))

    eq("ACCOUNT.SIG_VALIDATION_FAILED",
       norm_int(must_match(sol_acct, r"_SIG_VALIDATION_FAILED\s*=\s*(\d+)\s*;", "ZkAceAccountV2.sol", errors) or "0"),
       norm_int(must_match(lean_acct, r"def SIG_FAILED\s*:\s*Nat\s*:=\s*(\d+)[ \t]*$", "AccountV2.lean", errors) or "0"))

    # Verify self-brick guards and authEpoch exist in Solidity
    must_match(sol_acct, r"uint64 public authEpoch;", "ZkAceAccountV2.sol:authEpoch", errors)
    must_match(sol_acct, r"function invalidateSignatures\(\)", "ZkAceAccountV2.sol:invalidateSignatures", errors)
    must_match(sol_acct, r"guardian_ == address\(this\)", "ZkAceAccountV2.sol:selfGuardianGuard", errors)
    must_match(sol_acct, r"address\(newValidator\) == address\(this\)", "ZkAceAccountV2.sol:selfValidatorGuard", errors)
    checks += 4

    # ── 3. GoldilocksField.sol & StarkVerifierV2.sol <-> GoldilocksStarkV2.lean
    sol_gold = read(SOL_DIR / "GoldilocksField.sol")
    sol_stark = read(SOL_DIR / "StarkVerifierV2.sol")
    lean_gold = read(LEAN_DIR / "GoldilocksStarkV2.lean")

    eq("GOLDILOCKS.P",
       norm_int(must_match(sol_gold, r"uint256 internal constant P\s*=\s*(0x[0-9a-fA-F]+|\d+)\s*;", "GoldilocksField.sol", errors) or "0"),
       norm_int(must_match(lean_gold, r"def P\s*:\s*Nat\s*:=\s*(\d+)[ \t]*$", "GoldilocksStarkV2.lean", errors) or "0"))

    for sol_name, lean_name in [
        ("TRACE_LENGTH", "V2_TRACE_LEN"),
        ("NUM_QUERIES", "V2_NUM_QUERIES"),
        ("MIN_UNIQUE_QUERIES", "V2_MIN_UNIQUE_QUERIES"),
    ]:
        sv = must_match(sol_stark, rf"uint256 (?:internal|private|public) constant {sol_name}\s*=\s*(\d+)\s*;", f"StarkVerifierV2.sol:{sol_name}", errors)
        lv = must_match(lean_gold, rf"def {lean_name}\s*:\s*Nat\s*:=\s*(\d+)[ \t]*$", f"GoldilocksStarkV2.lean:{lean_name}", errors)
        if sv and lv:
            eq(f"STARK.{sol_name}", norm_int(sv), norm_int(lv))

    # ── 4. PqMultisigValidator.sol <-> PqMultisig.lean ────────────────────────
    sol_msig = read(SOL_DIR / "PqMultisigValidator.sol")
    lean_msig = read(LEAN_DIR / "PqMultisig.lean")

    eq("MULTISIG.MAX_SIGNERS",
       norm_int(must_match(sol_msig, r"MAX_SIGNERS\s*=\s*(\d+)\s*;", "PqMultisigValidator.sol", errors) or "0"),
       norm_int(must_match(lean_msig, r"def MAX_SIGNERS\s*:\s*Nat\s*:=\s*(\d+)[ \t]*$", "PqMultisig.lean", errors) or "0"))

    def domain(sol, lean, name, literal, prefix, count=1):
        # Neither a missing value on BOTH sides nor a tag in a comment is a match.
        # Scope the check to the call site, not just occurrence anywhere in the file.
        contexts = {
            "DOMAIN_COMMITMENT": r",\s*threshold,",
            "DOMAIN_USEROP": r",\s*commitment,\s*messageHash\)",
            "DOMAIN_EIP1271": r",\s*commitment,\s*digest\)",
            "DOMAIN_SAFE_GUARD": r",\s*block\.chainid,\s*address\(this\),\s*safe,\s*pqEpoch,",
            "DOMAIN_SAFE_POP": r",\s*block\.chainid,\s*address\(this\),\s*safe,\s*nextEpoch,",
            "DOMAIN_SAFE_TSTORE": r"\)",
            "DOMAIN_ACCOUNT_OP": r",\s*address\(this\),\s*guardian,\s*authEpoch,",
            "DOMAIN_ACCOUNT_1271": r",\s*guardian,\s*authEpoch,",
        }
        tags = re.findall(prefix + r'\s*"([^"]+)"' + contexts[name], sol)
        lv = must_match(lean, rf'def {name}\s*:\s*String\s*:=\s*"([^"]+)"[ \t]*$', name, errors)
        eq(name, (tags, lv), ([literal] * count, literal))

    packed = r"abi\.encodePacked\("
    domain(sol_msig, lean_msig, "DOMAIN_COMMITMENT", "ZK-ACE:PQ-MULTISIG:v1", packed, 2)
    domain(sol_msig, lean_msig, "DOMAIN_USEROP", "ZK-ACE:PQ-MSIG-OP:v1", packed)
    domain(sol_msig, lean_msig, "DOMAIN_EIP1271", "ZK-ACE:PQ-MSIG-1271:v1", packed)

    # ── 5. ZkAceSafeGuard.sol <-> SafeGuard.lean ──────────────────────────────
    sol_sg = read(SOL_DIR / "ZkAceSafeGuard.sol")
    lean_sg = read(LEAN_DIR / "SafeGuard.lean")

    eq("SAFEGUARD.INTERFACE_ID",
       0xe6d7a83a,
       norm_hex(must_match(lean_sg, r"def SAFE_GUARD_INTERFACE_ID\s*:\s*Nat\s*:=\s*(0x[0-9a-fA-F]+)[ \t]*$", "SafeGuard.lean", errors) or "0"))

    must_match(sol_sg, r"SAFE_GUARD_INTERFACE_ID\s*=\s*type\(ISafeTransactionGuard\)\.interfaceId;", "Guard interface", errors)
    domain(sol_sg, lean_sg, "DOMAIN_SAFE_GUARD", "ZK-ACE:SAFE-GUARD:v1", packed)
    domain(sol_sg, lean_sg, "DOMAIN_SAFE_POP", "ZK-ACE:SAFE-POP:v1", packed)
    domain(sol_sg, lean_sg, "DOMAIN_SAFE_TSTORE", "ZK-ACE:SAFE-TSTORE:v1", r"_TRANSIENT_BASE_SLOT\s*=\s*keccak256\(")
    domain(sol_acct, lean_sg, "DOMAIN_ACCOUNT_OP", "ZK-ACE:ACCOUNT-OP:v2", packed)
    domain(sol_acct, lean_sg, "DOMAIN_ACCOUNT_1271", "ZK-ACE:ACCOUNT-1271:v2", packed)

    # Verify Safe post-increment nonce recovery, chainId binding, self-brick guards, and checked uint64 epoch arithmetic
    must_match(sol_sg, r"uint256 usedNonce\s*=\s*postIncrementNonce\s*-\s*1;", "ZkAceSafeGuard.sol:usedNonce", errors)
    must_match(sol_sg, r'abi\.encodePacked\("ZK-ACE:SAFE-GUARD:v1",\s*block\.chainid,', "ZkAceSafeGuard.sol:approvalChainId", errors)
    must_match(sol_sg, r'abi\.encodePacked\("ZK-ACE:SAFE-POP:v1",\s*block\.chainid,', "ZkAceSafeGuard.sol:popChainId", errors)
    must_match(sol_sg, r"address\(validator\) == address\(this\)", "ZkAceSafeGuard.sol:selfValidatorGuard", errors)
    must_match(sol_sg, r"address\(validator\) == msg\.sender", "ZkAceSafeGuard.sol:safeAsValidatorGuard", errors)
    checks += 5
    eq("SAFEGUARD.NO_UNCHECKED_EPOCH", "unchecked" not in sol_sg, True)

    if checks != 37:
        errors.append(f"Expected 37 checks, ran {checks}")
    if errors:
        print("FAIL: Source-to-Model Correspondence Gate detected drift:", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1

    print(f"PASS: All {checks} selected source, model and structural checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
