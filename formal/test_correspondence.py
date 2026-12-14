"""Regression tests for the source drift gate. Inputs are changed only in memory."""
import contextlib
import importlib.util
import io
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("gate", Path(__file__).with_name("check-correspondence.py"))
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class CorrespondenceTests(unittest.TestCase):
    def expect_failure(self, transform, label):
        original = Path.read_text

        def read(path, **kwargs):
            return transform(path.name, original(path, **kwargs))

        result = io.StringIO()
        with patch.object(Path, "read_text", read), contextlib.redirect_stderr(result):
            self.assertEqual(gate.main(), 1)
        self.assertIn(label, result.getvalue())

    def test_account_domain_drift(self):
        self.expect_failure(lambda name, text: text.replace("ZK-ACE:ACCOUNT-OP:v2", "old-label")
                            if name == "SafeGuard.lean" else text, "DOMAIN_ACCOUNT_OP")

    def test_missing_tag_on_both_sides(self):
        self.expect_failure(lambda name, text: text.replace("ZK-ACE:PQ-MSIG-1271:v1", ""),
                            "DOMAIN_EIP1271")

    def test_comment_does_not_count(self):
        self.expect_failure(lambda name, text: text.replace("uint64 public authEpoch;", "// uint64 public authEpoch;")
                            if name == "ZkAceAccountV2.sol" else text, "authEpoch")

    def test_numeric_prefix_does_not_count(self):
        self.expect_failure(lambda name, text: text.replace("SIG_SIZE = 3704;", "SIG_SIZE = 3704 + 1;")
                            if name == "SphincsC7Validator.sol" else text, "SIG_SIZE")


if __name__ == "__main__":
    unittest.main()
