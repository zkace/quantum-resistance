#!/usr/bin/env bash
# ==============================================================================
# ZK-ACE v2 — Reproducible Formal Verification & Contract Proof Runner
# ==============================================================================
# Lean proofs and axiom inventory, selected source checks, symbolic tests
# with Z3, and offline Foundry tests. No deployment or public RPC required.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"
require_internal=false
if [[ $# -eq 1 && $1 == --require-internal ]]; then
  require_internal=true
elif [[ $# -ne 0 ]]; then
  echo "Usage: ./formal/verify-all.sh [--require-internal]" >&2
  exit 2
fi
export FOUNDRY_OFFLINE=true
export RAYON_NUM_THREADS="${RAYON_NUM_THREADS:-2}"
export LEAN_NUM_THREADS="${LEAN_NUM_THREADS:-2}"
export FOUNDRY_OUT="${FOUNDRY_OUT:-contracts/out}"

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

printf '%s\n' "$AUDIT_OUTPUT" | python3 -B formal/check-axioms.py
python3 -B formal/test_axioms.py

# Local evidence is separate from the public library and its 56 required results.
extra=formal/internal/RetiredRegression.lean
if [[ -e "$extra" || -L "$extra" ]]; then
  (cd formal/lean && lake env lean "$REPO_ROOT/$extra") | python3 -B formal/check-axioms.py --internal
elif [[ "$require_internal" == true ]]; then
  echo "Missing required internal regression" >&2
  exit 1
else
  echo "Public checkout. No additional local regression present."
fi

echo ""
echo -e "${BOLD}${CYAN}=== [3/6] Solidity/Yul <-> Lean 4 Source Correspondence Gate ===${NC}"
python3 "${REPO_ROOT}/formal/check-correspondence.py"
python3 -B "${REPO_ROOT}/formal/test_correspondence.py"

echo ""
echo -e "${BOLD}${CYAN}=== [4/6] Foundry Compilation (Solc 0.8.28 Prague Bytecode) ===${NC}"
command -v forge >/dev/null 2>&1 || { echo -e "${RED}Missing forge (install Foundry).${NC}"; exit 1; }
(
  cd "${REPO_ROOT}"
  forge build --offline --ast --sizes
)

echo ""
echo -e "${BOLD}${CYAN}=== [5/6] Halmos Symbolic EVM Bytecode Verification (Z3) ===${NC}"
command -v halmos >/dev/null 2>&1 || { echo -e "${RED}Missing halmos (install halmos>=0.3.3).${NC}"; exit 1; }
halmos --version
(
  cd "${REPO_ROOT}"
  z3 --version
  log=$(mktemp)
  trap 'rm -- "$log"' EXIT
  halmos --solver-command "$(command -v z3)" --solver-threads 2 \
    --forge-build-out "$FOUNDRY_OUT" --contract ZkAceV2SymTest \
    --solver-timeout-assertion 30000 | tee "$log"
  python3 - "$log" <<'PY'
from pathlib import Path
import re, sys, hashlib
out = re.sub(r"\x1b\[[0-9;]*m", "", Path(sys.argv[1]).read_text())
expected = re.findall(r"function (check_\w+)\(", Path("contracts/test/ZkAceV2.sym.t.sol").read_text())
passed = re.findall(r"^\[PASS\] (check_\w+)\(", out, re.M)
if hashlib.sha256("\n".join(sorted(expected)).encode()).hexdigest() != "25ceb3fb2e496dea0ff1a9e80e121e1f7fcc535b6fd733b79df496ed30e68d23":
    sys.exit("FAIL: Symbolic test names changed")
if len(set(expected)) != 25 or sorted(expected) != sorted(passed) or re.search(r"bounds: \[[^\]]", out):
    sys.exit("FAIL: Expected all 25 symbolic tests to pass without reported loop bounds")
PY
)

echo ""
echo -e "${BOLD}${CYAN}=== [6/6] Foundry Unit, Multisig, Differential & Invariant Test Suite ===${NC}"
(
  cd "${REPO_ROOT}"
  log=$(mktemp)
  trap 'rm -- "$log"' EXIT
  forge test --offline --no-match-path 'contracts/test/*sym*.sol' --no-dynamic-test-linking | tee "$log"
  python3 -B formal/check-foundry.py < "$log"
  python3 -B formal/test_foundry.py < "$log"
)

echo ""
echo -e "${BOLD}${GREEN}ALL FORMAL VERIFICATION LAYERS, SYNC GATES AND CONTRACT SUITES PASSED.${NC}"
