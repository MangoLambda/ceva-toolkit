# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mutation tests for the offline research snapshot."""
import importlib.util
import unittest
from pathlib import Path

path = Path(__file__).resolve().parents[1] / "scripts" / "check_n3_4314.py"
spec = importlib.util.spec_from_file_location("check_n3_4314", path)
n3 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(n3)


class Findings(unittest.TestCase):
    def test_snapshot(self):
        n3.audit()

    def test_duplicate(self):
        data = n3.rows("coverage-4314")
        data[-1] = data[0]
        with self.assertRaises(ValueError):
            n3.coverage(data)

    def test_product(self):
        data = n3.rows("product-samples")
        data[0]["measured"] = f'{int(data[0]["measured"], 16) ^ 1:08X}'
        with self.assertRaisesRegex(ValueError, "product mismatch"):
            n3.products(data, n3.coverage(n3.rows("coverage-4314")))

    def test_omission(self):
        data = n3.rows("predicate-samples")
        data[0]["taken"] = str(1 - int(data[0]["taken"]))
        with self.assertRaisesRegex(ValueError, "omission"):
            n3.predicates(data, n3.coverage(n3.rows("coverage-4314")))

    def test_omitted_prefix(self):
        data = n3.rows("wide-accesses")
        r = next(x for x in data if x["producer_extension"] == "packed" and x["source_upper"] == "1")
        r["source_upper"] = "0"
        with self.assertRaisesRegex(ValueError, "pointer difference"):
            n3.wide(data)

    def test_listing_field(self):
        data = n3.rows("vector-operands")
        r = next(x for x in data if x["pc"] == "0x1185c" and x["pointer"] == "5")
        self.assertEqual(r["step"], "64")
        r["step"] = "896"
        with self.assertRaisesRegex(ValueError, "vector step"):
            n3.vectors(data, n3.rows("field-conflicts"))


if __name__ == "__main__":
    unittest.main()
