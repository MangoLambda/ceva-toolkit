# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check arithmetic, event counts, reporting and simulation error detection."""
from contextlib import redirect_stdout
import io
import json
import unittest
from unittest.mock import patch

import benchmark as b


class BenchmarkTest(unittest.TestCase):
    def test_report_and_wide_trace(self):
        stream = io.StringIO()
        argv = ["benchmark.py", "--json", "--trace", "check.json"]
        with patch("sys.argv", argv), patch.object(b.Path, "write_text") as output:
            with redirect_stdout(stream):
                b.main()
        output.assert_called_once()
        trace = json.loads(output.call_args.args[0])
        result = json.loads(stream.getvalue())
        narrow, wide = result["results"]
        self.assertEqual(result["samples"], 1920)
        self.assertEqual(result["busy_polls"], 4)
        self.assertEqual([row["mhz"] for row in result["results"]], [10, 20])
        for row in (narrow, wide):
            self.assertTrue(row["verified"])
            self.assertEqual(sum(r["packets"] for r in row["regions"]), row["packets"])
            self.assertEqual(sum(r["slots"] for r in row["regions"]), row["slots"])
            self.assertEqual(sum(row["units"].values()), row["slots"])
            self.assertEqual(row["units"]["VA"], 2810)
        self.assertEqual((narrow["packets"], narrow["pmem_bytes"]), (18186, 5696))
        self.assertEqual((wide["packets"], wide["pmem_bytes"]), (20491, 6144))
        self.assertEqual(wide["units"]["VB"], 15711)
        self.assertEqual(len(trace), 20491)
        self.assertEqual(sum(len(p["slots"]) for p in trace), 27122)
        self.assertTrue(all(p["slots"] and p["pc"] % 2 == 0 for p in trace))
        self.assertEqual(sum(p["slots"] == ["nop"] for p in trace), 1497)
        self.assertTrue(any(len(p["slots"]) >= 3 for p in trace))

    def test_signed_average_rounds_down(self):
        # Wide IQ has two eight-byte snapshots per output. Select antenna 0.
        raw = bytes([128, 255] + [0]*6 + [129, 0] + [0]*6) * b.N
        weights = (32, 0, 0, 0, 0, 0, 0, 0)
        self.assertEqual(b.ref.reference(raw, weights, (0, 0), 3), bytes([128, 255])*b.N)

    def test_reject_read_before_copy(self):
        worker = b.Worker(wide=True)
        with self.assertRaisesRegex(AssertionError, "before simulated DMA completion"):
            worker.read_u8(worker.layout.raw)

    def test_output_error_location(self):
        with self.assertRaisesRegex(AssertionError, "IQ byte 2"):
            b.verify_bytes("IQ", b"abc", b"abd")

    def test_reject_unknown_width(self):
        with self.assertRaisesRegex(ValueError, "Supported benchmark widths"):
            b.run(30)


if __name__ == "__main__":
    unittest.main()
