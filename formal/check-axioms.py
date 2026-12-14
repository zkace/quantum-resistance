"""Check Lean kernel output against a pinned public inventory or the local supplement."""
import argparse
from hashlib import sha256
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent
PUBLIC_NAMES = "33db3f491dce0dc24654ac5f6f4c883b459a3cd9df147d3d147b18f4acf61400"
EXTRA_SOURCE = "d2838a28e210ac301d9a8f9d491fd665243bca4cebcb8fbbdcc50a85287bde62"
ALLOWED = {"propext", "Classical.choice", "Quot.sound"}


def declared(files):
    names = []
    for file in files:
        src = file.read_text()
        namespace = re.search(r"^namespace (\S+)", src, re.M)
        for name in re.findall(r"^theorem (\w+)", src, re.M):
            if not namespace:
                raise ValueError(f"Missing namespace in {file}")
            names.append(namespace[1] + "." + name)
    return sorted(names)


def check(output, internal=False):
    if internal:
        file = ROOT / "internal/RetiredRegression.lean"
        if sha256(file.read_bytes()).hexdigest() != EXTRA_SOURCE:
            raise ValueError("Internal regression differs from the reviewed source")
        expected = declared([file])
        if len(expected) != 1:
            raise ValueError("Expected one internal regression")
    else:
        expected = declared((ROOT / "lean/ZkAceFormal").glob("*.lean"))
        if len(set(expected)) != 56 or sha256("\n".join(expected).encode()).hexdigest() != PUBLIC_NAMES:
            raise ValueError("Public Lean declarations differ from the 56 required names")

    seen = []
    for line in output.strip().splitlines():
        match = re.fullmatch(r"'([^']+)' (?:does not depend on any axioms|depends on axioms: \[([^\]]+)\])", line.strip())
        if not match:
            raise ValueError("Unexpected Lean output")
        if match[2] and set(map(str.strip, match[2].split(","))) - ALLOWED:
            raise ValueError("Unapproved kernel dependency for " + match[1])
        seen.append(match[1])
    if sorted(seen) != expected:
        raise ValueError("Missing, extra or duplicate theorem in kernel output")
    return len(seen)


def check_publications(output):
    """Check the claimed axiom sets, including statements with no dependencies."""
    for relative in ("docs/formal-verification.md", "website/public/verification.html"):
        text = (ROOT.parent / relative).read_text()
        published = re.findall(
            r"'ZkAceFormal[.\w]+' (?:does not depend on any axioms|depends on axioms: \[[^\]]+\])",
            text,
        )
        if sorted(published) != sorted(line.strip() for line in output.strip().splitlines()):
            raise ValueError(f"Published kernel dependencies differ from Lean in {relative}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--internal", action="store_true")
    args = parser.parse_args()
    output = sys.stdin.read()
    n = check(output, args.internal)
    if not args.internal:
        check_publications(output)
    print(f"PASS {n}/{n} {'internal regression' if args.internal else 'public Lean theorem'} checks with approved kernel dependencies.")
