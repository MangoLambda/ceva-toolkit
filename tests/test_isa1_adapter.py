# SPDX-License-Identifier: AGPL-3.0-or-later
"""The seven generated arithmetic modules must fit the existing 16-row result ABI."""
from contextlib import redirect_stderr, redirect_stdout
import importlib.util
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from ceva_toolkit import evidence, isa1, program, ram
from ceva_toolkit.backend import asm
from ceva_toolkit.cli import main
from test_isa1_results import fixture, _replace_word


class Copies(unittest.TestCase):
    def test_fixed_variants(self):
        with TemporaryDirectory() as tmp:
            out = Path(tmp) / "new"
            files = isa1.write_copies(out)
            self.assertEqual(len(files), 7)
            with self.assertRaises(FileExistsError):
                isa1.write_copies(out)
            ids = []
            for batch in isa1.batches():
                path = out / batch["id"] / "arith.py"
                self.assertEqual([path], list(path.parent.iterdir()))
                # Only import freshly generated source in this test-owned directory.
                spec = importlib.util.spec_from_file_location("variant", path)
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                self.assertEqual(mod.CASES, batch["cases"])
                ids.extend(mod.CASES)
                self.assertEqual(mod.expected(), batch["expected"])
                self.assertEqual((mod.BASE, mod.OFFSET, len(mod.EXTRA)), (2176, 2432, 1280))
                for offset in range(8):
                    a = asm.CevaAsm(0)
                    a.emit(asm.enc_vec_init())
                    a.nop(offset)
                    mod.emit(a, 0x2000)
                    self.assertLessEqual(a.labels["arith_end"]-a.labels["arith"], 1100)
                    a.halt()
                    _, words = a.finalize()
                    sim = program.Runner(words, 0, False)
                    sim.load_bytes(0x2000+mod.BASE, mod.EXTRA)
                    sim.run(max_packets=1024)
                    self.assertTrue(sim.halted)
                    expected = mod.DATA + ram.GUARD + b"".join(isa1._row(v) for v in mod.expected()) + ram.GUARD
                    self.assertEqual(sim.dump_bytes(0x2000+mod.BASE, len(expected)), expected)
                    self.assertEqual(sim.vlbf["vps0"], 1)
            self.assertEqual(ids, [r["id"] for r in ram.manifest()["cases"]])

    def test_atomic_import_and_replay(self):
        with evidence.database(":memory:") as db:
            logs = [fixture(b, f"{i+1:08x}") for i, b in enumerate(isa1.batches())]
            with self.assertRaises(ValueError):
                evidence.import_isa1(db, [logs[0], logs[0]])
            self.assertEqual(db.execute("SELECT count(*) FROM isa1_batches").fetchone(), (0,))
            with self.assertRaises(ValueError):
                evidence.import_isa1(db, [logs[0], "truncated"])
            result = evidence.import_isa1(db, logs)
            self.assertEqual(result, dict(origin="reported", batches=7, cases=60, mismatches=0))
            with self.assertRaises(ValueError):
                evidence.import_isa1(db, logs[:1])
            self.assertEqual(db.execute("SELECT count(*) FROM hardware_results").fetchone(), (0,))
            report = evidence.report(db)
            self.assertEqual({s["origin"] for s in report["sessions"]}, {"reported"})
            db.execute("UPDATE isa1_batches SET measurements='{}'")
            with self.assertRaises(ValueError):
                evidence.report(db)

    def test_cli_disagreement_and_privacy(self):
        with TemporaryDirectory() as tmp, redirect_stdout(StringIO()), redirect_stderr(StringIO()):
            folder = Path(tmp)
            log, report, page = folder/"private.log", folder/"report.json", folder/"report.html"
            text = fixture(isa1.batches()[0], "bbed0123")
            log.write_text("private-user-label\n"+_replace_word(text, 2, 15, "badc0ded"))
            args = ["hardware", "import-isa1", "--db", str(folder/"lab.sqlite"),
                    "--html", str(page), "--json", str(report), str(log)]
            self.assertEqual(main(args), 3)
            result = json.loads(report.read_text(encoding="utf8"))
            self.assertEqual(result["sessions"][0]["observations"][0]["differences"], {"v2": [15]})
            for p in (page, report):
                serialized = p.read_text(encoding="utf8")
                self.assertNotIn("private-user-label", serialized)
                self.assertNotIn("bbed0123", serialized)
            self.assertEqual(main(args), 1)
