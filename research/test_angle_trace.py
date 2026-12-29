# SPDX-License-Identifier: AGPL-3.0-or-later
import unittest

from angle_trace import address_shape, analyze, field_evidence, load_shape
from pathlib import Path
import os


class TraceTests(unittest.TestCase):
    def test_reject_unrelated_input(self):
        with self.assertRaises(ValueError):
            analyze(b"")

    def test_short_and_long_fields(self):
        self.assertEqual(address_shape([0xb3c9,(2<<10)|(13<<5)|3]),(7,2,13,3))
        self.assertEqual(load_shape([0x4412]),(7,2,"short"))
        self.assertEqual(load_shape([0x8520,0x4e03]),(5,0,"long"))
        self.assertIsNone(address_shape([0xb3c8,0]))
        self.assertIsNone(load_shape([0x8520,6]))

    def test_no_wraparound(self):
        packets=[(0,"",[(("unresolved","?"),[0xb3c9,1])]),
                 (4,"",[(("openofdm","SC.mov a0, r1"),[0x0f10])])]
        stats=field_evidence(packets)
        self.assertEqual(stats["earlier_moves"][1]["pairs"],0)

    @unittest.skipUnless(os.getenv("CEVA_N3_IMAGE"),"optional external plaintext absent")
    def test_private_image_when_available(self):
        path=Path(os.environ["CEVA_N3_IMAGE"])
        report=analyze(path.read_bytes())
        for table in report["tables"].values():
            self.assertLess(table["max_error_lsb"],0.5)
        self.assertEqual(len(report["base_loads"]),6)
        self.assertEqual(report["paths"]["pr2_taken"]["packets"],15)
        self.assertEqual(report["paths"]["pr2_clear"]["packets"],59)
        self.assertEqual(report["paths"]["pr2_clear"]["calls"],4)
        fields=report["fields"]
        self.assertEqual(fields["earlier_moves"][2],{"pairs":94,"index":85,"base":0,"dest":0})
        self.assertEqual(fields["pairs_by_distance"][2]["short"],{"matches":58,"pairs":59})
        self.assertEqual(fields["pairs_by_distance"][2]["long"],{"matches":44,"pairs":44})
        self.assertEqual(fields["distance2_mismatches"],["0xb6ae"])
        self.assertEqual([row["nearby_matches"] for row in fields["table_candidates"][:2]],
                         [["0x218be"],["0x218ba"]])


if __name__=="__main__":
    unittest.main()
