# SPDX-License-Identifier: AGPL-3.0-or-later
"""Public N3 evidence should remain checkable without private bench dependencies."""
import importlib.util
from pathlib import Path
import unittest


path = Path(__file__).resolve().parents[1] / "scripts" / "check_n3_screen.py"
spec = importlib.util.spec_from_file_location("check_n3_screen", path)
screen = importlib.util.module_from_spec(spec)
spec.loader.exec_module(screen)


class ScreenTests(unittest.TestCase):
    def test_inventory(self):
        data = screen.inventory()
        self.assertEqual(len(data), 13444)
        mixed = [r for r in data if r["encoding"] == "B3B6 001E"]
        self.assertEqual([r["review"] for r in mixed], ["loader standalone"])

    def test_wrong_scale_and_word(self):
        row = dict(encoding="B3C9 09A3", formula="2*x+y", x="325764487",
                   y="4293886753", n="", low_word="26C50E2F")
        screen.example(row)
        with self.assertRaises(ValueError):
            screen.example(dict(row, formula="x+y"))
        with self.assertRaises(ValueError):
            screen.example(dict(row, low_word="1349CBC9"))


if __name__ == "__main__":
    unittest.main()
