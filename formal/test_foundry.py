"""Regression checks against this run's actual offline Forge output."""
from pathlib import Path
import runpy
import sys

check = runpy.run_path(str(Path(__file__).with_name("check-foundry.py")))["check"]


def check_controls(out):
    check(out)
    for bad in (
        "Warning: no tests match the provided pattern",
        out.replace("120 tests passed", "119 tests passed"),
        out.replace("E2E_ArbitrumTest", "OtherTest"),
        out.replace("invariant_safeGuard_epochsStrictlyMonotonic", "changed"),
        out.replace("calls: 128000", "calls: 128"),
    ):
        try:
            check(bad)
        except ValueError:
            continue
        raise AssertionError("The Foundry gate accepted a partial or changed run")
    print("PASS five negative controls for the offline Foundry inventory.")


if __name__ == "__main__":
    check_controls(sys.stdin.read())
