# SPDX-License-Identifier: AGPL-3.0-or-later
"""Cross-check arithmetic and file formats with deterministic independent inputs."""
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
import json
from pathlib import Path
import random
from tempfile import TemporaryDirectory
import unittest

from ceva_toolkit.backend import VENDOR, sim, asm, cevax
from ceva_toolkit.cli import main
from ceva_toolkit.program import assemble, image, listing, load, run

ROOT = Path(__file__).resolve().parents[1]
EX = ROOT / "examples"


def pack(re, im):
    return (re & 65535) | ((im & 65535) << 16)


class Programs(unittest.TestCase):
    def test_reference_jobs(self):
        for name, n in (("iq", 3), ("iq_serial", 4), ("filter", 6), ("packed", 2)):
            with self.subTest(name=name):
                fixture = json.loads((EX / (name.split("_")[0] + ".json")).read_text())
                r = run(load(EX / (name + ".s")), fixture, collect=True)
                self.assertTrue(r["halted"] and r["checked"])
                self.assertEqual(len(r["trace"]), n)
                self.assertEqual(r["packets"], n)

    def test_signed_complex_full_vectors(self):
        rng = random.Random(4271)
        values = [-32768, -32767, -1, 0, 1, 32766, 32767] + [rng.randrange(-32768, 32768) for _ in range(24)]
        for conj in (False, True):
            for mode, shift in enumerate((16, 15, 15, 14, 13, 12)):
                words = assemble(f"enc_vlbf({mode}, 'vps0')\nenc_va_vmpyxp(0, 1, 2, conj={conj})\nhalt")
                for _ in range(12):
                    a, b, expected = [], [], []
                    for _ in range(16):
                        x, y, u, v = rng.choices(values, k=4)
                        a.append(pack(x, y))
                        b.append(pack(u, v))
                        if conj:
                            v = -v
                        expected.append(pack((x*u-y*v)//2**shift, (x*v+y*u)//2**shift))
                    result = run(words, {"registers": {"v0": a, "v1": b}})
                    self.assertEqual(result["registers"]["v2"], expected)

    def test_community_images(self):
        samples = sorted((VENDOR / "examples").rglob("*.s"))
        self.assertEqual(len(samples), 35)
        tails = []
        for p in samples:
            text = p.read_text(encoding="utf-8")
            reference = cevax.assemble(text)
            if reference.loop_problems:
                tails.append(p.name)
                with self.assertRaises(ValueError):
                    assemble(text)
                continue
            words = assemble(text)
            self.assertEqual(asm.unswizzle_128(image(words)), words)
            self.assertEqual([w for row in listing(words) for w in row["cells"]], words)
            self.assertEqual(list(cevax.image(reference)),
                             [int.from_bytes(b, "little") for b in (image(words)[i:i+2] for i in range(0, 2*len(words), 2))])
        self.assertEqual(len(tails), 5)

    def test_reject_corrupt_or_unmodeled_siblings(self):
        for case in (
            "nop || enc_vb_vmovi(2,1)",
            "enc_vlddw(1,1,unit=1) || enc_vb_alu('vadd16', 0,10,7)",
            "SC.mov{12} #0x30,r3 || S.mov #0x12345,a1",
            "enc_vlbf(1,'vps0') || enc_va_vmpyxp(0,1,2)",
            "SQ.br{t} end || enc_vb_vmovi(2,1)",
            "enc_vb_alu('vxor',0,1,2) || enc_vb_alu('vand',3,4,5)",
        ):
            with self.subTest(case=case), self.assertRaises(ValueError):
                assemble(case + "\nend:\nhalt")

    def test_unsupported_simulation(self):
        for case in ("enc_cmp_eq_imm5(2,17)", "SQ.callr{t} 0x10", "SQ.brr{nt,ext} 0x10",
                     "SQ.br{t,ds1} 0x10", "SQ.mov a16,lci0", ".cells 5C90", ".cells 5C10"):
            with self.subTest(case=case), self.assertRaisesRegex(sim.SimError, "unmodeled"):
                run(assemble(case+"\nhalt"))

    def test_branch_width_and_labels(self):
        for addr in (0, 0xffff, 0x80000000, 0xfffffffe, 0x100000000):
            if addr % 2 or addr > 0xffffffff:
                with self.assertRaises(ValueError):
                    assemble(f"SQ.br{{t}} {addr}")
            else:
                self.assertEqual(assemble(f"SQ.br{{t}} {addr}")[:4], asm.enc_br_abs(addr, taken=True))
        base = 0x80000000
        words = assemble("SQ.br{t} end\nnop\nend:\nhalt", base)
        self.assertEqual([r["pc"] for r in run(words, base=base, collect=True)["trace"]], [base, base+10])

    def test_hazards_and_limit(self):
        with self.assertRaises(sim.TimingHazard):
            run(assemble("enc_vb_alu('vxor',0,1,2)\nenc_vb_alu('vadd16',2,1,3)\nhalt"))
        with self.assertRaises(sim.SimError):
            run(assemble("again:\nnop\nSQ.br{t} again"), limit=7)

    def test_invalid_inputs(self):
        for src in ("x:\nnop\nx:\nhalt", "enc_halt(__import__('os'))", "enc_ret() or 7",
                    ".cells 10000", ".mem -1", "enc_vb_alu('vxor',0,1,2,True)", "enc_unknown()"):
            with self.subTest(src=src), self.assertRaises(ValueError):
                assemble(src)
        for fixture in ({"registers": {"v17": [0]*16}}, {"read": {"0xffffffff": 2}},
                        {"registers": {"v1": [1]}}, {"expect": {"v1": [1]*16}}, {"bad": 0}):
            with self.subTest(fixture=fixture), self.assertRaises(ValueError):
                run(assemble("halt"), fixture)
        for bad in ([0x3d01], [0xf800, 1], [0xbfff], [0xc000, 0]):
            with self.assertRaises(ValueError):
                listing(bad)

    def test_cli_roundtrip(self):
        with TemporaryDirectory() as d, redirect_stderr(StringIO()):
            folder = Path(d)
            src, program, trace, html = [folder / s for s in ("x.s", "x.bin", "t.json", "p.html")]
            src.write_bytes((EX / "iq.s").read_bytes())
            self.assertEqual(main(["asm", str(src), "-o", str(program)]), 0)
            with redirect_stdout(StringIO()) as buf:
                self.assertEqual(main(["disasm", str(program), "--source"]), 0)
            self.assertEqual(image(assemble(buf.getvalue())), program.read_bytes())
            with redirect_stdout(StringIO()):
                self.assertEqual(main(["simulate", str(program), "--trace", str(trace),
                                       "--input", str(EX / "iq.json")]), 0)
                self.assertEqual(main(["profile", str(trace), "--html", str(html)]), 0)
            self.assertIn("toolya", html.read_text(encoding="utf-8"))
            self.assertEqual(main(["profile", str(src), "--html", str(src)]), 1)
            self.assertEqual(src.read_bytes(), (EX / "iq.s").read_bytes())
            words = [0x3ca0]*7 + asm.enc_mov32_r(0x80000001, 0) + [0x3ca0]*5
            program.write_bytes(image(words))
            with redirect_stdout(StringIO()) as buf:
                self.assertEqual(main(["disasm", str(program), "--source"]), 0)
            self.assertEqual(assemble(buf.getvalue()), words)
