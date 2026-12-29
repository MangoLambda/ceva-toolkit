# SPDX-License-Identifier: AGPL-3.0-or-later
import json
import re
import unittest

from ceva_toolkit.backend import asm, sim, trace
from ceva_toolkit.profiler import analyze, render


def inspect_slots(*packets):
    return analyze({"pc": 4*i, "slots": [p] if isinstance(p, str) else p}
                   for i, p in enumerate(packets))


MUL = "VA.vmpyxp{8op,conj} vi0[0], vi1[0], vi2[0]"
ADD = "VB.vadd16{8op} vi2[0], vi3[0], vi4[0]"
SUB = "VB.vsub16{8op} vi5[0], vi6[0], vi7[0]"


class ProfileTests(unittest.TestCase):
    def test_strict_distances_against_cpu(self):
        # Exercise the full encoder -> packet decoder path including three-cell forms.
        mul = asm.enc_va_vmpyxp(1, 2, 4)
        add = asm.enc_vb_alu("vadd16", 4, 10, 12)
        store = asm.enc_vstdw(4, 0)
        xor = asm.enc_vb_alu("vxor", 0, 3, 4)
        sub = asm.enc_vb_alu("vsub16", 0, 3, 4)
        shift = asm.enc_vb_vshiftw(1, 0, 4)
        load = asm.enc_vlddw(1, 4, "s0")
        for producer, consumer, need in [(mul, add, 5), (mul, store, 4),
                                        (sub, store, 1), (sub, add, 3),
                                        (xor, add, 2), (shift, add, 3), (load, add, 1)]:
            for gap in sorted({1, need, max(1, need-1)}):
                with self.subTest(producer=producer, consumer=consumer, gap=gap):
                    code = producer + [0x3ca0]*(gap-1) + consumer
                    cpu = sim.CevaSim(code, collect_hazards=True)
                    cpu.run()
                    result = analyze(trace.iter_packets(code))
                    self.assertEqual(result["summary"]["unmodeled"], 0)
                    self.assertEqual(result["summary"]["hazards"], len(cpu.hazards))
                    self.assertEqual(result["summary"]["hazards"], int(gap < need))
                    self.assertEqual(result["edges"][0]["required"], need)
                    self.assertEqual(result["summary"]["dependency_bound"], need + 1)

    def test_compound_dependency_chain(self):
        report = inspect_slots(MUL, "nop", ADD, "LS0.vstdw{8dw} vi4[0], (r0)")
        self.assertEqual(report["critical_path"], [0, 2, 3])
        self.assertEqual(report["summary"]["dependency_bound"], 7)
        self.assertEqual(report["summary"]["hazards"], 1)
        self.assertEqual(report["opportunities"]["nop_slack"], [])
        self.assertEqual(report["packets"][0]["last_use"], {"vi2": 2})

    def test_snapshot_and_anti_dependencies(self):
        load = "LS0.vlddw{8dw} (r0)+s0, vi2[0]"
        report = inspect_slots(load, ["|| " + load, ADD], ADD, load)
        links = {(e["from"], e["to"], e["kind"]) for e in report["edges"] if e["reg"] == "vi2"}
        self.assertEqual(links, {(0, 1, "RAW"), (0, 1, "WAW"), (1, 2, "RAW"),
                                 (1, 3, "WAW"), (2, 3, "WAR")})
        self.assertEqual(report["summary"]["slots"], 5)
        self.assertEqual(report["summary"]["unit_bound"], 3)
        self.assertEqual(report["hazards"], [])
        self.assertTrue(any(e["reg"] == "r0" and e["kind"] == "RAW" for e in report["edges"]))

    def test_split_and_overlapping_vector_writes(self):
        a = "LS0.vlddw{8dw,vu0} (r0), vi2[0]"
        b = "LS1.vlddw{8dw,vu1} (r1), vi2[0]"
        self.assertFalse(inspect_slots([a, b], ADD)["hazards"])
        self.assertEqual(inspect_slots([a, a])["hazards"][0]["kind"], "WAW")
        report = inspect_slots(a, b, ADD)
        self.assertEqual([e["from"] for e in report["edges"]], [0, 1])

    def test_shift_pointer_and_sequence(self):
        result = inspect_slots("VB.vmovi #-2, vc1", "VB.vshiftw{8op,ar} vi0[0], vc1, vi1[0]",
                               "SC.mov #0x00001000, r0", "LS0.vlddw{8dw} (r0)+0x40, vi0[0]",
                               "SC.adds r0, #1, r1", "SQ.mov a0, lci0",
                               "SQ.bkrep lci0, 0x00000004  (disp=+0x4)")
        self.assertEqual([h["packet"] for h in result["hazards"]], [1, 3, 4, 6])
        self.assertEqual(result["packets"][3]["slots"][0]["writes"], ["r0", "vi0"])

    def test_bundle_rules(self):
        dual = "VB.vaddsub16{8op} vi1[0], vi2[0], vi3[0], vi4[0]"
        report = inspect_slots([dual, "M0.mpy a1l, a2h, a4", "M1.mac a9l, a10l, a11"],
                               [SUB, "LS1.ld{2dw} (r2)+, a1, a2"])
        self.assertEqual([h["kind"] for h in report["hazards"]], ["bundle", "bundle"])
        conflict = inspect_slots(["VB.vlbf #1, vps0", MUL])
        self.assertEqual(conflict["hazards"][0]["kind"], "bundle")

    def test_predicate_and_control_fields(self):
        result = inspect_slots("SC.cmpzs{eq} r2, prs0", "LS0.st{dw} a1, (r2), ?prs0",
                               "SQ.eint", "SQ.dint", "SQ.set #0x3f, imask", "SQ.rst #0xf, ipendt",
                               "LS0.st{dw} a1, (r2)+, ?prs0")
        self.assertEqual(result["summary"]["unmodeled"], 1)
        self.assertEqual(result["hazards"][0]["packet"], 1)
        self.assertEqual([e["reg"] for e in result["edges"]], ["prs0", "irq_enabled"])

    def test_unknown_barrier_and_untrusted_text(self):
        text = ".cells </script><script>alert(1)</script>"
        result = inspect_slots(MUL, text, ADD, "VB.vlbf #0x5555", ADD.replace("8op", "unknown"))
        self.assertFalse(result["edges"])
        self.assertEqual(result["summary"]["unmodeled"], 3)
        doc = render(result)
        self.assertNotIn(text, doc)
        self.assertIn("toolya — https://toolya.dev", doc)
        data = re.search(r'id="report">(.*?)</script>', doc).group(1)
        self.assertEqual(json.loads(data), result)

    def test_individual_cut_screen(self):
        self.assertEqual(inspect_slots(MUL, SUB)["opportunities"]["va_vb_pairs"], [0])
        self.assertEqual(inspect_slots(MUL, SUB, "halt")["opportunities"]["va_vb_pairs"], [0])
        self.assertEqual(inspect_slots(MUL, SUB, "ret")["opportunities"]["va_vb_pairs"], [])
        self.assertEqual(inspect_slots(MUL, ADD)["opportunities"]["va_vb_pairs"], [])
        self.assertEqual(inspect_slots(SUB, "nop", MUL)["opportunities"]["nop_slack"], [1])
        blocked = inspect_slots(MUL, "nop", "nop", "nop", SUB, ADD)
        self.assertEqual(blocked["opportunities"], {"va_vb_pairs": [], "nop_slack": []})

    def test_empty_bad_and_repeated_packets(self):
        self.assertEqual(analyze([])["summary"]["dependency_bound"], 0)
        self.assertEqual(inspect_slots("nop")["critical_path"], [])
        with self.assertRaises(ValueError):
            analyze([{"pc": 1, "slots": []}])
        report = analyze([{"pc": 0x20, "slots": [SUB]}] * 1500)
        self.assertEqual(report["summary"]["distinct_pcs"], 1)
        self.assertEqual(report["units"]["VB"]["busy"], 1500)
        self.assertEqual(report["summary"]["dependency_bound"], 1500)
        self.assertEqual(len(report["edges"]), 1499)
