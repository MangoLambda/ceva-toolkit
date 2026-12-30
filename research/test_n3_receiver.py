# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run without the hardware adapter, a firmware image or any third-party package."""
import csv
import importlib.util
from pathlib import Path
import unittest

path = Path(__file__).resolve().parents[1] / "scripts" / "check_n3_receiver.py"
spec = importlib.util.spec_from_file_location("check_n3_receiver", path)
n3 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(n3)


class ReceiverTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.forms, cls.rows = n3.audit()

    def test_scope(self):
        self.assertEqual(len(self.forms), 3156)
        self.assertEqual(tuple(map(sum, zip(*self.forms.values()))), (2992, 287, 1058))
        self.assertEqual(sum(a & b for a, b, _ in self.forms.values()), 123)
        self.assertEqual(len(self.rows), 590)

    def test_energy_and_conjugation(self):
        self.assertEqual(n3.energy(0x80008000), 0x80000000)
        self.assertEqual(n3.energy(0xfffc0003), 25)
        self.assertEqual(n3.product(0x00004000, 0x40000000, 16), 0xf0000000)
        self.assertEqual(n3.product(0x40000000, 0x00004000, 16), 0x10000000)
        self.assertEqual(n3.product(0xffff, 1, 16), 0xffff)
        self.assertEqual(n3.product(0x80008000, 0x80008000, 16), 0x8000)

    def test_reduction_boundaries(self):
        old = list(range(16))
        x = [0xffffffff] + [0]*6 + [3, 9] + [0]*6 + [4]
        self.assertEqual(n3.reduce8(x, old), [2] + old[1:8] + [13] + old[9:])

    def test_word_steps(self):
        self.assertEqual(n3.load_delta([0xe755, 0x4000, 0x3800]), 32)
        self.assertEqual(n3.load_delta([0xe741, 0x4000, 0x3bfb]), -320)

    def test_splits_and_controls(self):
        pairs = [r for r in self.rows if r["test"] == "branch"]
        self.assertEqual(set(r["encoding"] for r in pairs), set(n3.BRANCHES))
        for start in range(0, 60, 10):
            group = pairs[start:start+10]
            for i in range(0, 8, 2):
                control, issued = group[i:i+2]
                self.assertTrue(control["omit"])
                self.assertFalse(issued["omit"])
                for k in ("encoding", "x", "seed", "forward", "fall"):
                    self.assertEqual(control[k], issued[k])
                self.assertNotEqual(control["observed"], issued["observed"])
            for i in (8, 9):
                r = group[i]
                self.assertFalse(r["omit"])
                self.assertEqual(r["observed"] == r["forward"], r["seed"])

    def test_reject_changed_outputs(self):
        fields = dict(clear="after_first", energy="result", accumulate="result", reduce="result",
                      conjugate="result", scale="restored", energy_load="loaded", load="step",
                      store="stored", conditional_store="on", branch="observed")
        for r in self.rows:
            k = fields[r["test"]]
            val = r[k]
            changed = [*val[:-1], val[-1] ^ 1] if isinstance(val, list) else val ^ 1
            with self.subTest(form=r["encoding"], field=k), self.assertRaises(ValueError):
                n3.replay({**r, k: changed})

    def test_packet_control_and_scope(self):
        row = next(r for r in self.rows if r["test"] == "energy_load")
        for field in ("energy_only", "load_only"):
            changed = list(row[field])
            changed[8] ^= 1
            with self.assertRaises(ValueError):
                n3.replay({**row, field: changed})
        with (n3.DATA / "hardware-coverage.csv").open(encoding="utf8", newline="") as f:
            rows = list(csv.DictReader(f))
        with self.assertRaises(ValueError):
            n3.inventory(rows + [rows[0]])
        next(r for r in rows if r["standalone"] == "0")["standalone"] = "1"
        with self.assertRaises(ValueError):
            n3.inventory(rows)


if __name__ == "__main__":
    unittest.main()
