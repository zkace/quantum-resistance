"""Check the release gate against disposable copies of both finished previews."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent


class ReleaseTest(unittest.TestCase):
    def test_preview_gate(self):
        with tempfile.TemporaryDirectory(prefix="zkace-manifest-") as directory:
            site = Path(directory) / "website"
            vault = Path(directory) / "vault"
            reference = Path(directory) / "manifest.json"
            shutil.copytree(ROOT / os.getenv("WEBSITE_DIST", "website/dist"), site)
            shutil.copytree(ROOT / os.getenv("VAULT_DIST", "vault-app/dist"), vault)

            def run(*args):
                return subprocess.run(
                    ["node", "scripts/release-manifest.mjs", *args], cwd=ROOT,
                    env=dict(os.environ, WEBSITE_DIST=str(site), VAULT_DIST=str(vault)),
                    text=True, capture_output=True, timeout=10,
                )

            first = run("--preview", "--json")
            self.assertEqual(first.returncode, 0, first.stderr)
            reference.write_text(first.stdout)
            worker, = (vault / "assets").glob("crypto-worker-*.js")
            entry, = (vault / "assets").glob("index-*.js")
            for file, change, reason in [
                (vault / "index.html", lambda s: s.replace("zkace-release-policy", "missing-policy"), "Missing preview policy"),
                (site / "scanner.js", lambda s: s + " ", "stale public file"),
                (worker, lambda s: "", "mismatched crypto worker"),
                (entry, lambda s: s + " ", "differs from the reference"),
            ]:
                with self.subTest(file=file.name):
                    original = file.read_bytes()
                    try:
                        file.write_bytes(change(original.decode()).encode())
                        result = run("--check", reference)
                        self.assertEqual(result.returncode, 1)
                        self.assertIn(reason, result.stderr)
                    finally:
                        file.write_bytes(original)
            digest = hashlib.sha256(reference.read_bytes()).hexdigest()
            rollback = ("--rollback", reference, "--expect-sha256", digest)
            self.assertEqual(run(*rollback).returncode, 0)
            self.assertNotEqual(run("--rollback", reference).returncode, 0)
            self.assertNotEqual(run(*rollback[:-1], "0" * 64).returncode, 0)
            self.assertNotEqual(run(*rollback, "--preview").returncode, 0)
            self.assertNotEqual(run("--preveiw").returncode, 0)
            extra = site / "unexpected.txt"
            extra.write_text("unreviewed")
            self.assertNotEqual(run("--preview").returncode, 0)
            self.assertNotEqual(run(*rollback).returncode, 0)
            extra.unlink()
            asset = site / "manifest.json"
            original = asset.read_bytes()
            asset.unlink()
            self.assertNotEqual(run("--preview").returncode, 0)
            asset.write_bytes(original)
            final = run("--check", reference)
            self.assertEqual(final.returncode, 0, final.stderr)


if __name__ == "__main__":
    unittest.main()
