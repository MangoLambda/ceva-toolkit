# SPDX-License-Identifier: AGPL-3.0-or-later
import json
from pathlib import Path
import unittest

from ceva_toolkit import catalog
from ceva_toolkit.backend import asm, cevax, sim
from ceva_toolkit.program import encode_packet


class CatalogTests(unittest.TestCase):
    def setUp(self):
        self.rows = catalog.records()

    def test_coverage_obligations(self):
        self.assertEqual(len(self.rows), len({r["id"] for r in self.rows}))
        self.assertEqual({n for r in self.rows for n in r["opendji_rows"]}, set(range(2, 53)))
        self.assertEqual(sorted(f["opendji_row"] for r in self.rows for f in r["fixed"]), list(range(2, 87)))
        layouts = [v for r in self.rows for v in r["layouts"]]
        self.assertEqual(sorted(v["opendji_row"] for v in layouts if v["opendji_row"]), list(range(2, 81)))
        self.assertEqual(sum(len(vs) for _, _, vs in cevax.codec.FORMS), len(layouts))
        expected = {name for name in dir(asm) if name.startswith("enc_")} - {
            "enc_vb_mode_init", "enc_mod_init", "enc_vec_init", "enc_sp_init_dmem", "enc_vliw_hdr",
        }
        self.assertEqual({fn for r in self.rows for fn in r["encoders"]}, expected)
        for r in self.rows:
            with self.subTest(r["id"]):
                self.assertTrue(r["effect"] and r["syntax"] and r["examples"])
                self.assertIn(r["simulation"], ("accepted", "stub", "unsupported", "partial"))
                self.assertEqual(r["timing"] == "model", bool(r["distances"]))
                self.assertTrue(all(url.startswith("https://github.com/") for url in r["sources"].values()))

    def test_assemble_and_decode_every_advertised_sample(self):
        for row in self.rows:
            for case in row["examples"]:
                with self.subTest(row["id"], cells=case["cells"]):
                    words = [int(w, 16) for w in case["cells"].split()]
                    if case["encoder"]:
                        self.assertEqual(encode_packet(case["encoder"], 0, {}), words)
                    if case["text_roundtrip"]:
                        self.assertEqual(encode_packet(case["text"], 0, {}), words)
                    self.assertTrue(case["encoder"] or case["text_roundtrip"])
                    self.assertEqual(asm.decode_one(words, 0, 0)[0].strip(), case["openofdm"])
                    if case["text"]:
                        self.assertEqual(cevax.decode(words), (case["text"], len(words)))
            for fixed in row["fixed"]:
                with self.subTest(fixed["text"]):
                    self.assertEqual(cevax.encode(fixed["text"]), [int(x, 16) for x in fixed["cells"].split()])

    def test_status_and_latency_are_scoped(self):
        by_id = {r["id"]: r for r in self.rows}
        self.assertEqual(by_id["ls0.push"]["simulation"], "stub")
        self.assertEqual(by_id["sq.callr"]["simulation"], "partial")
        self.assertEqual(by_id["s.cmp"]["simulation"], "partial")
        self.assertEqual(by_id["va.vsqax"]["simulation"], "unsupported")
        self.assertFalse(by_id["vb.vclr"]["distances"])
        self.assertEqual(by_id["vb.vxor"]["distances"]["vb_vxor"]["vb"], 2)
        for row in self.rows:
            for producer, readers in row["distances"].items():
                for reader, distance in readers.items():
                    self.assertEqual(distance, sim.required_distance(producer, reader, strict=True))

    def test_queries_and_fresh_copies(self):
        self.assertEqual(catalog.search("vmpy")[0]["id"], "va.vmpy")
        self.assertEqual(catalog.search("cmp.eq")[0]["id"], "s.cmp")
        self.assertEqual(catalog.search("0xEE04 4080")[0]["id"], "va.vmpy")
        self.assertEqual(catalog.search("enc_vb_vshiftw")[0]["id"], "vb.vshiftw")
        self.assertIn("enc_va_vmpyxp_conj", catalog.describe("vmpyxp"))
        self.assertEqual(catalog.search("not_a_mnemonic"), [])
        self.rows[0]["examples"].clear()
        self.assertTrue(catalog.records()[0]["examples"])

    def test_standalone_reference(self):
        rendered = catalog.render_html()
        path = Path(__file__).resolve().parents[1] / "docs/isa.html"
        self.assertEqual(path.read_text(encoding="utf-8"), rendered)
        data = rendered.split('<script id="isa" type="application/json">', 1)[1].split("</script>", 1)[0]
        self.assertEqual(json.loads(data)["records"], self.rows)
        self.assertNotIn("<script src=", rendered)
        self.assertIn("https://toolya.dev", rendered)
        self.assertNotIn("</script><div>", catalog.render_html({"example": "</script><div>"}))


if __name__ == "__main__":
    unittest.main()
