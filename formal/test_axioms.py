"""Negative controls for the public proof inventory, independent of local extras."""
from pathlib import Path
import runpy
import unittest

root = Path(__file__).parent
gate = runpy.run_path(str(root / "check-axioms.py"))
check = gate["check"]
names = gate["declared"]((root / "lean/ZkAceFormal").glob("*.lean"))
lines = [f"'{n}' depends on axioms: [propext, Classical.choice, Quot.sound]" for n in names]


class PublicInventory(unittest.TestCase):
    def test_complete(self):
        self.assertEqual(check("\n".join(reversed(lines))), 56)

    def test_partial_extra_duplicate(self):
        for sample in (lines[:-1], lines + lines[:1], lines[1:] + lines[1:2], []):
            with self.assertRaises(ValueError):
                check("\n".join(sample))

    def test_changed_published_dependencies(self):
        # Names and kernel allowlist alone cannot detect stale per-theorem claims.
        changed = "\n".join(lines).replace("propext, Classical.choice, Quot.sound", "Classical.choice", 1)
        self.assertEqual(check(changed), 56)
        with self.assertRaisesRegex(ValueError, "Published kernel dependencies"):
            gate["check_publications"](changed)

    def test_unexpected_output(self):
        for bad in ("sorryAx", "other", "unapproved"):
            with self.assertRaises(ValueError):
                check("\n".join(lines).replace("propext", bad, 1))
        with self.assertRaises(ValueError):
            check("\n".join(lines + ["unexpected output"]))


if __name__ == "__main__":
    unittest.main()
