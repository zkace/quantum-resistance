"""Verify the offline inventory in Forge 1.10.1 output. An empty filter can exit zero."""
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent


def check(text):
    out = re.sub(r"\x1b\[[0-9;]*m", "", text)
    totals = re.findall(r"^Ran (\d+) test suites .*?: (\d+) tests passed, (\d+) failed, (\d+) skipped", out, re.M)
    if totals != [("17", "120", "0", "2")]:
        raise ValueError("Expected 17 offline suites with 120 passes and two skips. Review any inventory change.")
    skipped = re.findall(r"^Ran 1 test for \S+:(\w+)\n\[SKIP[^]]*\] setUp\(\)", out, re.M)
    if sorted(skipped) != ["E2E_ArbitrumMainnetTest", "E2E_ArbitrumTest"]:
        raise ValueError("Unexpected skipped tests")
    for name, count in (("ZkAceAccountV2", 5), ("ZkAceSafeGuard", 4)):
        src = ROOT / "contracts/test" / (name + ".invariant.t.sol")
        expected = re.findall(r"function (invariant_\w+)\(", src.read_text())
        if len(set(expected)) != count or any(out.count("[PASS] " + fn + "\n") != 1 for fn in expected):
            raise ValueError("Missing or duplicate invariant for " + name)
        if name + "InvariantTest invariants (runs: 256, calls: 128000, reverts: 0)" not in out:
            raise ValueError("Incomplete invariant run for " + name)


if __name__ == "__main__":
    check(sys.stdin.read())
    print("PASS offline Foundry inventory and both v2 invariant runs.")
