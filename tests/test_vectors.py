# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exercise the fixed conformance kernels entirely inside the offline model."""
from collections import Counter
import json
import math
import struct
import unittest

from ceva_toolkit import program
from ceva_toolkit.backend import sim
from ceva_toolkit.vectors import cases


def _complex(word):
    return complex(*struct.unpack("<hh", struct.pack("<I", word)))


class Vectors(unittest.TestCase):
    def setUp(self):
        self.by_id = {case["id"]: case for case in cases()}

    def test_stable_fresh_fixture_data(self):
        entries = cases()
        self.assertEqual(len(self.by_id), len(entries))
        self.assertEqual(Counter(c["kind"] for c in entries), {"arithmetic": 20, "mode": 30, "schedule": 10})
        self.assertEqual(json.loads(json.dumps(entries)), list(self.by_id.values()))
        entries[0]["fixture"]["registers"]["v1"][4] = 42
        entries[0]["fixture"]["expect"]["v2"][0] = 7
        self.assertEqual(cases(), list(self.by_id.values()))

    def test_output_poison_and_lane_shape(self):
        observed = 0
        for key, case in self.by_id.items():
            with self.subTest(case=key):
                self.assertRegex(key, r"^[a-z][a-z0-9-]+$")
                fixture = case["fixture"]
                self.assertEqual(set(fixture), {"registers", "expect"})
                regs, results = fixture["registers"], fixture["expect"]
                self.assertTrue(results)
                self.assertEqual(set(regs) - set(results), {"v0", "v1"})
                for name, values in (*regs.items(), *results.items()):
                    self.assertRegex(name, "^v[0-5]$")
                    self.assertEqual(len(values), 16)
                    self.assertTrue(all(type(w) is int and 0 <= w < 2**32 for w in values))
                poison = [value for label in results for value in regs[label]]
                self.assertEqual(len(poison), len(set(poison)))
                for label, values in results.items():
                    self.assertTrue(all(a != b for a, b in zip(regs[label], values)))
                    observed += len(values)
        self.assertEqual(observed, 1280)

    def test_all_cases_assemble_and_pass_strict_simulation(self):
        allowed = {
            "VB.vlbf", "VB.vmovi", "VA.vmpyxp", "VB.vadd16", "VB.vsub16", "VB.vadd32",
            "VB.vsub32", "VB.vand", "VB.vxor", "VB.vshift", "VB.vshiftw", "VB.vaddsub16",
            "VB.vswasw", "nop", "halt",
        }
        for name, case in self.by_id.items():
            with self.subTest(case=name):
                words = program.assemble(case["source"])
                self.assertLessEqual(len(program.image(words)), 128)
                result = program.run(words, case["fixture"], collect=True, limit=64)
                self.assertTrue(result["halted"])
                self.assertEqual(result["trace"][-1]["slots"], ["halt"])
                self.assertEqual(set(result["checked"]), set(case["fixture"]["expect"]))
                for pkt in program.listing(words):
                    for slot in pkt["slots"]:
                        self.assertIn(slot.split("{")[0].split()[0], allowed)

    def test_nontrivial_signed_boundaries(self):
        def out(key, index, dest="v2"):
            return self.by_id[key]["fixture"]["expect"][dest][index]

        # -32768 + -32768 wraps in each half, a full word retains the carry.
        self.assertEqual(out("vadd16", 0), 0)
        self.assertEqual(out("vadd32", 0), 0x00010000)
        self.assertEqual(out("vaddsub16", 1, "v3"), 0x0001ffff)
        self.assertEqual(out("vsub32", 1), 0x0000ffff)
        self.assertEqual(out("vshiftw-ar-right1", 0), 0xc000c000)
        self.assertEqual(out("vshift-lg-right1", 0), 0x40004000)
        self.assertEqual(out("vshiftw-lg-right1", 0), 0x40004000)
        self.assertNotEqual(out("vshift-lg-right1", 5), out("vshiftw-lg-right1", 5))
        self.assertEqual(out("vswasw", 11), 0)
        self.assertEqual(out("vswasw", 11, "v3"), 0x00020000)
        # Full-precision (2**31)/65536 wraps into the sign bit.
        self.assertEqual(out("vmpyxp-m0-conj", 0), 0x8000)
        # The floor of a tiny negative product is -1, even at the largest scale.
        self.assertEqual(out("vmpyxp-m0-conj", 2), 0x0000ffff)

    def test_mode_discrimination(self):
        signatures = {}
        # A complex double holds each signed 16-bit product sum exactly.
        for mode in (0, 1, 2, 3, 4, 5, *range(8, 16)):
            for conj in (True, False):
                case = self.by_id[f"vmpyxp-m{mode}-" + ("conj" if conj else "plain")]
                regs, expect = (case["fixture"][k] for k in ("registers", "expect"))
                divisor = 2**case["metadata"]["right_shift"]
                for a, b, actual in zip(regs["v0"], regs["v1"], expect["v2"]):
                    prod = _complex(a) * (_complex(b).conjugate() if conj else _complex(b))
                    self.assertEqual(actual & 65535, math.floor(prod.real / divisor) & 65535)
                    self.assertEqual(actual >> 16, math.floor(prod.imag / divisor) & 65535)
                signature = tuple(expect["v2"])
                if mode == 2:
                    self.assertEqual(signatures[signature], (1, conj))
                else:
                    self.assertNotIn(signature, signatures)
                    signatures[signature] = mode, conj
        self.assertEqual(len(signatures), 26)

    def test_mode_transitions_have_separate_destinations(self):
        for name in ("transition-1-0-1", "transition-1-5-2"):
            case = self.by_id[name]
            for reg, mode in enumerate(case["metadata"]["sequence"], start=2):
                ref = self.by_id[f"vmpyxp-m{mode}-conj"]["fixture"]["expect"]["v2"]
                self.assertEqual(case["fixture"]["expect"][f"v{reg}"], ref)

    def test_recorded_schedules_include_alignment(self):
        paths = {
            "va-vb": ("va", "vb"),
            "vb-va": ("vb_alu", "va"),
            "xor-add": ("vb_vxor", "vb"),
            "addsub-butterfly": ("vb_alu", "vb_vswasw"),
        }
        for code, ports in paths.items():
            gap = sim.required_distance(*ports, strict=True)
            results = []
            for distance in (gap, gap+1):
                case = self.by_id[f"{code}-d{distance}"]
                meta = case["metadata"]
                self.assertEqual(meta["model_minimum"], gap)
                self.assertEqual(meta["distance"], distance)
                words = program.assemble(case["source"])
                run = program.run(words, case["fixture"], collect=True)
                issued = {s.split("{")[0]: i for i, p in enumerate(run["trace"]) for s in p["slots"]}
                self.assertEqual(issued[meta["consumer"]] - issued[meta["producer"]], distance)
                results.append(case["fixture"]["expect"])
            self.assertEqual(*results)

    def test_pair_outputs_equal_standalone(self):
        for key, reference in (("pair-add", "vadd16"), ("pair-shift", None)):
            case = self.by_id[key]
            words = program.assemble(case["source"])
            pairs = [pkt for pkt in program.listing(words) if len(pkt["slots"]) > 1]
            self.assertEqual(len(pairs), 1)
            self.assertEqual([s.split("{")[0] for s in pairs[0]["slots"]],
                             ["VA.vmpyxp", case["metadata"]["sibling"]])
            got = case["fixture"]["expect"]
            self.assertEqual(got["v2"], self.by_id["vmpyxp-m1-conj"]["fixture"]["expect"]["v2"])
            if reference:
                self.assertEqual(got["v3"], self.by_id[reference]["fixture"]["expect"]["v2"])
            else:
                expected = self.by_id["vshiftw-ar-right1"]["fixture"]["expect"]["v2"]
                for value, shifted in zip(expected, got["v3"]):
                    one, three = _complex(value), _complex(shifted)
                    self.assertEqual(three.real, one.real // 4)
                    self.assertEqual(three.imag, one.imag // 4)

    def test_unwritten_and_last_lane_detected(self):
        case = self.by_id["addsub-butterfly-d4"]
        with self.assertRaisesRegex(ValueError, "v2 mismatch"):
            program.run(program.assemble("halt"), case["fixture"])
        case["fixture"]["expect"]["v5"][15] ^= 1
        with self.assertRaisesRegex(ValueError, "v5 mismatch"):
            program.run(program.assemble(case["source"]), case["fixture"])


if __name__ == "__main__":
    unittest.main()
