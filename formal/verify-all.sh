#!/usr/bin/env bash
# ==============================================================================
# ZK-ACE v2 — Reproducible Formal Verification & Contract Proof Runner
# ==============================================================================
# Independently reproduces BOTH formal verification layers plus source sync & Foundry:
#   1. Lean 4 (v4.36.0): builds all 41 theorems (pure Lean 4 core)
#   2. Lean 4 Kernel Audit: executes `#print axioms` on all 41 theorems and
#      FAILS CLOSED if `sorryAx`, `Lean.ofReduceBool`, `Lean.trustCompiler`,
#      or ANY custom axiom appears outside {propext, Classical.choice, Quot.sound}
#   3. Source-to-Model Sync Gate (`formal/check-correspondence.py`): mechanically
#      checks every Solidity/Yul constant, mask, domain tag & bound vs Lean 4
#   4. Solc 0.8.28 (Cancun): builds exact deployment bytecode in `contracts/out`
#   5. Halmos 0.3.3 + Z3: symbolically proves all 20 EVM bytecode properties
#      directly on `contracts/out` (zero profile divergence, zero timeouts)
#   6. Foundry: runs the full concrete, differential, multisig & 128k-call invariant suites
# ==============================================================================

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PATH="${HOME}/.elan/bin:${HOME}/.venvs/fv/bin:${HOME}/.foundry/bin:${HOME}/.cargo/bin:${PATH}"

RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

echo -e "${BOLD}${CYAN}=== [1/6] Lean 4 Formal Proof Build (ZkAceFormal) ===${NC}"
command -v lake >/dev/null 2>&1 || { echo -e "${RED}Missing lake (install Lean 4 via elan).${NC}"; exit 1; }
lean --version
(
  cd "${REPO_ROOT}/formal/lean"
  LEAN_NUM_THREADS="${LEAN_NUM_THREADS:-1}" lake build
)

echo ""
echo -e "${BOLD}${CYAN}=== [2/6] Lean 4 Kernel Axiom Audit (#print axioms) ===${NC}"
AUDIT_OUTPUT="$(
  cd "${REPO_ROOT}/formal/lean"
  lake env lean ZkAceFormal/AxiomAudit.lean
)"
echo "${AUDIT_OUTPUT}"

# Fail closed unless ALL 41 theorems are printed and ONLY standard Lean 4 core
# axioms appear (no sorryAx, no Lean.ofReduceBool, no custom axioms).
python3 - "${AUDIT_OUTPUT}" <<'PY'
import re, sys

output = sys.argv[1]
allowed = {"propext", "Classical.choice", "Quot.sound"}
lines = [ln.strip() for ln in output.splitlines() if ln.strip()]

checked = 0
for ln in lines:
    m_none = re.match(r"^'([^']+)' does not depend on any axioms$", ln)
    if m_none:
        checked += 1
        continue
    m_ax = re.match(r"^'([^']+)' depends on axioms: \[([^\]]*)\]$", ln)
    if m_ax:
        thm = m_ax.group(1)
        axs = {a.strip() for a in m_ax.group(2).split(",") if a.strip()}
        disallowed = axs - allowed
        if disallowed:
            print(f"FAIL: Theorem {thm} depends on disallowed axiom(s): {sorted(disallowed)}", file=sys.stderr)
            sys.exit(1)
        checked += 1
        continue
    print(f"FAIL: Unexpected line in AxiomAudit output: {ln}", file=sys.stderr)
    sys.exit(1)

if checked != 41:
    print(f"FAIL: Expected 41 audited theorems, found {checked}", file=sys.stderr)
    sys.exit(1)

print(f"PASS: All {checked}/41 Lean 4 theorems verified with ZERO sorryAx, ZERO compiler-trust axioms, and ZERO custom axioms.")
PY

echo ""
echo -e "${BOLD}${CYAN}=== [3/6] Solidity/Yul <-> Lean 4 Source Correspondence Gate ===${NC}"
python3 "${REPO_ROOT}/formal/check-correspondence.py"

echo ""
echo -e "${BOLD}${CYAN}=== [4/6] Foundry Compilation (Solc 0.8.28 Cancun Bytecode) ===${NC}"
command -v forge >/dev/null 2>&1 || { echo -e "${RED}Missing forge (install Foundry).${NC}"; exit 1; }
(
  cd "${REPO_ROOT}"
  forge build --sizes
)

echo ""
echo -e "${BOLD}${CYAN}=== [5/6] Halmos Symbolic EVM Bytecode Verification (Z3) ===${NC}"
command -v halmos >/dev/null 2>&1 || { echo -e "${RED}Missing halmos (install halmos>=0.3.3).${NC}"; exit 1; }
halmos --version
(
  cd "${REPO_ROOT}"
  halmos --forge-build-out contracts/out --contract ZkAceV2SymTest --solver-timeout-assertion 30000
)

echo ""
echo -e "${BOLD}${CYAN}=== [6/6] Foundry Unit, Multisig, Differential & Invariant Test Suite ===${NC}"
(
  cd "${REPO_ROOT}"
  forge test --no-match-path 'contracts/test/*sym*.sol' --no-dynamic-test-linking
)

echo ""
echo -e "${BOLD}${GREEN}ALL FORMAL VERIFICATION LAYERS, SYNC GATES AND CONTRACT SUITES PASSED.${NC}"
