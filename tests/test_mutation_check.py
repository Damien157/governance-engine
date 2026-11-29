"""scripts/mutation_check.py: the stale-bytecode trap, restore, and case anchors."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import mutation_check as mc  # noqa: E402
from mutation_cases import CASES  # noqa: E402


class TestMutationCheck(unittest.TestCase):
    def test_same_size_same_second_mutation_is_detected(self):
        # A same-size edit with the original mtime: a naive run loads the stale
        # .pyc; the harness (purge + -B + PYTHONDONTWRITEBYTECODE) must see it.
        self.assertTrue(mc.self_test(verbose=False))

    def test_every_case_anchor_applies_exactly_once(self):
        ids = [c["id"] for c in CASES]
        self.assertEqual(len(ids), len(set(ids)))
        for case in map(lambda c: mc.Case(**c), CASES):
            text = (ROOT / case.file).read_text(encoding="utf-8")
            mutated = mc.apply(text, case.patches, case.id)
            self.assertNotEqual(mutated, text, case.id)
            self.assertTrue(case.tests, case.id)
        prefixes = {c["id"].split("-")[0] for c in CASES}
        self.assertTrue({"51", "52", "53", "sqlite"} <= prefixes)

    def test_file_restored_even_when_the_run_crashes(self):
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "m.py").write_text("X = 1\n")
            case = mc.Case(id="t", title="t", file="m.py", patches=(("X = 1", "X = 2"),), tests=("x",))
            with mock.patch.object(mc, "run_tests", side_effect=RuntimeError("boom")):
                with self.assertRaises(RuntimeError):
                    mc.check_case(case, root=root, baseline=False)
            self.assertEqual((root / "m.py").read_text(), "X = 1\n")

    def test_surviving_mutation_is_reported_not_passed(self):
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "m.py").write_text("X = 1\n")
            (root / "test_m.py").write_text("import m\n\ndef test_x():\n    assert m.X in (1, 2)\n")
            case = mc.Case(id="t", title="t", file="m.py", patches=(("X = 1", "X = 2"),), tests=("test_m.py",))
            ok, report = mc.check_case(case, root=root, pythonpath=(".",))
            self.assertFalse(ok)
            self.assertIn("MUTATION SURVIVED", report)
            self.assertEqual((root / "m.py").read_text(), "X = 1\n")
            self.assertFalse(list(root.rglob("*.pyc")))

    def test_purge_removes_pycache_and_pyc(self):
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "a" / "__pycache__").mkdir(parents=True)
            (root / "a" / "__pycache__" / "x.cpython-312.pyc").write_bytes(b"0")
            (root / "b.pyc").write_bytes(b"0")
            mc.purge_bytecode(root)
            self.assertFalse((root / "a" / "__pycache__").exists())
            self.assertFalse((root / "b.pyc").exists())


if __name__ == "__main__":
    unittest.main()
