# SPDX-License-Identifier: AGPL-3.0-or-later
import json
from collections import Counter
from pathlib import Path
import re
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from ceva_toolkit import published


class Published(unittest.TestCase):
    def setUp(self):
        self.rows = published.rows()

    def test_every_source_word_once(self):
        files = list((published.VENDOR / "examples/vector").glob("*.s"))
        self.assertEqual(len(files), 18)
        self.assertEqual(len({r["id"] for r in self.rows}), 76)
        self.assertEqual(json.loads(json.dumps(self.rows)), self.rows)
        for path in files:
            with self.subTest(example=path.name):
                text = path.read_text(encoding="utf-8")
                declared = re.search(r"// expect:\s+(0x\w+) = (.+)", text)
                expected = [int(word, 0) for word in declared[2].split(",")]
                source = published.BASE + "/examples/vector/" + path.name + "#L"
                group = [r for r in self.rows if r["source"].startswith(source)]
                self.assertEqual([word for r in group for word in r["outputs"]], expected)
                for i, r in enumerate(group):
                    inputs = r["inputs"]
                    self.assertEqual(len(r["outputs"]), 16)
                    self.assertEqual(int(inputs["result_address"], 0), int(declared[1], 0) + i * 64)
                    line = int(r["source"].removeprefix(source))
                    self.assertTrue(text.splitlines()[line - 1].startswith(inputs["operation"]))
                    self.assertIn("Published E420Z", r["notes"])

    def test_mode_claims_are_separate_from_output_words(self):
        modes = [r for r in self.rows if r["inputs"]["kind"] == "mode"]
        counts = Counter(r["inputs"]["vps0"] for r in modes)
        self.assertEqual(counts, Counter([*range(17), 4]))
        repeated = [r for r in modes if r["inputs"]["vps0"] == 4]
        self.assertNotEqual(repeated[0]["source"], repeated[1]["source"])
        self.assertEqual(repeated[0]["outputs"], repeated[1]["outputs"])
        self.assertEqual([r["inputs"]["vps0"] for r in modes if not any(r["outputs"])], [6, 7, 16])

        def signed(half):
            return ((half & 0xffff) ^ 0x8000) - 0x8000

        for r in modes:
            shift = r["inputs"]["reported_right_shift"]
            if shift is None:
                self.assertEqual(r["outputs"], [0] * 16)
                continue
            data = r["inputs"]["memory"]["0x63100"]
            values = []
            for x, y in zip(data[:8], data[8:]):
                a, b, c, d = signed(x), signed(x >> 16), signed(y), signed(y >> 16)
                real, imag = (a*c + b*d) >> shift, (b*c - a*d) >> shift
                values.append(((imag & 65535) << 16) | (real & 65535))
            self.assertEqual(r["outputs"], values * 2)

    def test_source_and_packed_distances(self):
        timed = [r for r in self.rows if r["inputs"]["kind"] == "timing"]
        self.assertEqual(len(timed), 31)
        gaps = Counter(r["inputs"]["packed_distance"] - r["inputs"]["source_distance"] for r in timed)
        self.assertEqual(gaps, {0: 20, 1: 11})
        baseline = [r for r in self.rows if r["inputs"]["kind"] == "timing-control"]
        self.assertEqual([r["outputs"][0] for r in baseline], [0x0bad0001])
        observed = [r for r in timed if r["inputs"]["section"] == "T5"]
        self.assertEqual([r["inputs"]["source_distance"] for r in observed], [1, 2, 3])
        self.assertEqual([r["inputs"]["packed_distance"] for r in observed], [2, 3, 4])
        self.assertEqual([r["outputs"][0] for r in observed], [0x0bad0000, 0x5678, 0x5678])
        self.assertEqual({r["inputs"]["reported_minimum"] for r in observed}, {2})

    def test_reject_unpinned_corpus(self):
        with TemporaryDirectory() as tmp, patch.object(published, "VENDOR", Path(tmp)):
            with self.assertRaisesRegex(ValueError, "missing or modified"):
                published.rows()

    def test_all_input_blocks_and_pointer_side_effects(self):
        def first(name):
            return next(r for r in self.rows if r["inputs"]["example"] == name)

        self.assertEqual(set(first("vec_ld_stride.s")["inputs"]["memory"]), {"0x63100", "0x64100"})
        self.assertEqual(first("vec_copy.s")["outputs"][-1], 0x63120)
        self.assertEqual(first("vec_ld_memcpy.s")["outputs"][-1], 0x63140)
        self.assertEqual(first("vec_unit_move.s")["inputs"]["memory"], {})
