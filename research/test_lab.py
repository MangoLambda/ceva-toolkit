# SPDX-License-Identifier: AGPL-3.0-or-later
import io
from contextlib import redirect_stdout
import struct
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

import lab
from scan import survey, sections
from stock_report import hits
from shift_check import check as check_stock_shifts
from common import ca, cs, dsp_container
import os
from test_signatures import fixture

def blob(*words):
    return struct.pack(f"<{len(words)}H", *words)

class Scanner(unittest.TestCase):
    def test_joined_records(self):
        # A mode write straddles two adjacent PMEM records.
        first=ca.swizzle_128([0x3ca0]*7+[0xbff5])
        second=ca.swizzle_128([0x8600]+[0x3ca0]*7)
        raw=dsp_container.pack_container([(1,0,first),(1,16,second)])
        n,c,e=survey(raw,"bllk-joined")
        key=("placeholder","VB.vlbf","BFF5 8600")
        self.assertEqual((n,c[key],e[key][0]),(15,1,14))
        self.assertEqual(survey(raw,"bllk")[1][key],0)
        # A gap, a data record or a rewind must break the join.
        for tail in ([(1,32,second)],[(2,0,first),(1,16,second)],[(1,0,second)]):
            raw=dsp_container.pack_container([(1,0,first)]+tail)
            self.assertEqual(len(list(sections(raw,"bllk-joined",0))),2)
            self.assertEqual(survey(raw,"bllk-joined")[1][key],0)

    def test_g3_boundaries(self):
        self.assertEqual(list(hits([1,1],[1]*5,{0,2,5})),
                         [(0,True,True),(1,False,False),(2,True,False),(3,False,False)])

    def test_multi_tail_addsub(self):
        notes=[]
        op=ca.enc_vb_vaddsub16(0,1,0,1)
        _,counts,_=survey(blob(0x3d09,*op,0x3ca0),"cells",notes=notes)
        self.assertEqual([r[2] for r in notes if r[1]=="extension_fit"],["FFF2 D010 38E1"])
        self.assertFalse(any(k[1]=="VB.vaddsub16" for k in counts))
        notes.clear()
        survey(blob(0x3d09,*op[:2],0x3ca0,op[2]),"cells",notes=notes)
        self.assertNotIn("extension_fit",[r[1] for r in notes])

    def test_ignored_prefix(self):
        notes=[]
        survey(blob(0xf800,0x0000,0xfff5,0xc200,0x3ca0),"cells",notes=notes)
        self.assertIn("unassigned_prefix",[r[1] for r in notes])

    def test_g3_known_shifts(self):
        self.assertEqual(check_stock_shifts(),{"BFDA 135C":2031616,"BFDA 335C":2031616})

    def test_open_dji_record_boundaries(self):
        notes=[]
        first=ca.swizzle_128([0x3ca0]*5+[0x3ca0,0xbff5,0x5503])
        second=ca.swizzle_128([0xbff5,0xc20f,0x3d00,0x3c81]+[0x3ca0]*4)
        raw=dsp_container.pack_container([(1,0,first),(2,0x40,first),(1,0x73340000,second)])
        n,c,_=survey(raw,"bllk",notes=notes)
        self.assertEqual(n,13)
        self.assertEqual(sum(c.values()),13)
        self.assertEqual([r[1] for r in notes],["placeholder","known_field","header","hypothesis"])
        self.assertEqual(notes[0][2:5],("BFF5 5503","VB.vlbf #0x03, field_0x55",""))
        self.assertEqual(notes[2][:3],(0x73340004,"header","3D00"))
        self.assertEqual(notes[3][2],"3C81")
        self.assertEqual(survey(blob(0x3d00,0x3d00),"cells")[1][("framing","?","3D00 3D00")],1)
        for bad in (b"IM*H"+raw,raw[:-1],raw+b"x"):
            with self.assertRaises(ValueError):
                survey(bad,"bllk")

    def test_parallel_placeholder(self):
        notes=[]
        _,c,_=survey(blob(0xfff5,0x5503,0xbff5,0xc20f),"cells",notes=notes)
        self.assertEqual(c[("placeholder","VB.vlbf","BFF5 5503")],1)
        self.assertEqual(notes[0][4],"VB.vlbf")
        self.assertEqual(notes[0][-1],"FFF5 5503 BFF5 C20F")

    def test_cross_line_and_tail(self):
        inp=blob(*([0x3ca0]*7),0xee04,0x4080,0x38e4)
        n,results,examples=survey(inp,"cells",0x1000)
        key=("openofdm","VA.vmpy","EE04 4080 38E4")
        self.assertEqual(n,8)
        self.assertEqual(results[key],1)
        self.assertEqual(examples[key][0],0x100e)

    def test_bundle(self):
        n,c,_=survey(blob(0xd6a8,0x8b17,0xffda,0x501c,0x38e0),"cells")
        self.assertEqual(n,1)
        self.assertEqual(sorted(k[1] for k in c),["VA.vmpyxp","VB.vshiftw"])

    def test_unknown_does_not_execute(self):
        with patch.object(cs.CevaSim,"run",side_effect=AssertionError("unexpected execution")):
            _,c,_=survey(blob(0xbeef,0x1234,0x3ca0),"cells")
            self.assertEqual(c[("unresolved","?","BEEF 1234")],1)
            self.assertEqual(sum(c.values()),2)

    def test_malformed(self):
        for w in ([0xf800,0],[0x3d00],[0xffff],[0xdead,0x1234]):
            _,c,_=survey(blob(*w),"cells")
            self.assertEqual(next(iter(c))[0],"framing")
        for raw,fmt in [(b"IM*H"+"1234".encode(),"cells"),(b"abc","cells"),
                        (b"12","pmem"),(bytes(32),"container"),(bytes(17),"container")]:
            with self.assertRaises(ValueError):
                survey(raw,fmt)

    def test_section_selection(self):
        text=[0x3ca0]*7+[0x3007]
        image=dsp_container.pack_container([(2,0x800,bytes(32)),(1,0x100,ca.swizzle_128(text))])
        n,c,e=survey(image)
        self.assertEqual(n,8)
        self.assertEqual(sum(c.values()),8)
        self.assertEqual(e[("openofdm","nop","3CA0")][0],0x100)

class Evidence(unittest.TestCase):
    def test_lead_export(self):
        with tempfile.TemporaryDirectory() as d, redirect_stdout(io.StringIO()):
            path=Path(d)/"demo.bin"
            path.write_bytes(dsp_container.pack_container([(1,0,ca.swizzle_128(
                [0xbff5,0x5503,0x3d00,0x3c81]+[0x3ca0]*4))]))
            for fmt in ("container","bllk"):
                lab.index(self.db,path,fmt)
            lab.export(self.db,Path(d))
            self.assertEqual(lab.summary(self.db)["images"],1)
            self.assertEqual(lab.summary(self.db)["annotations"],dict(placeholder=1,header=1,hypothesis=1))
            self.assertIn("field_0x55",(Path(d)/"leads.csv").read_text())
            self.assertNotIn("3D00,1,1",(Path(d)/"leads.csv").read_text())

    def test_community_examples(self):
        with redirect_stdout(io.StringIO()):
            lab.examples(self.db)
        self.assertEqual(lab.summary(self.db)["files"],35)
        self.assertEqual(self.db.execute("select encoding from observations where decoder!='openofdm'").fetchall(),
                         [("87C2 40E8",)])

    def setUp(self):
        self.db=lab.connect(":memory:")
        self.addCleanup(self.db.close)

    def test_replay(self):
        lab.catalog(self.db)
        stats=lab.summary(self.db)
        self.assertEqual(stats["arithmetic"],80)
        self.assertEqual(dict(self.db.execute("select mhz,sum(packets) from profile group by mhz")),
                         {10:18186, 20:20491})
        self.assertEqual(stats["operand_cases"],{"agree":28352,"one encoder":3776})
        self.assertTrue(lab.ingest(self.db,fixture())["all_match"])
        self.assertEqual(lab.summary(self.db)["regressions"],14)
        with self.assertRaises(ValueError):
            lab.ingest(self.db,fixture())
        with redirect_stdout(io.StringIO()):
            self.assertEqual(lab.replay(self.db),0)
        lines=fixture().replace("1234abcd","87654321").splitlines()
        lines[16]=lines[16][:-8]+"deadbeef"
        self.assertFalse(lab.ingest(self.db,"\n".join(lines))["all_match"])
        with redirect_stdout(io.StringIO()) as log:
            self.assertEqual(lab.replay(self.db),1)
        self.assertIn("mismatch lanes [15]",log.getvalue())
        self.assertEqual(lab.summary(self.db)["capture_differences"],1)

    def test_incomplete_session(self):
        for a,b in (("recovery=0","recovery=1"), ("stop=1","stop=0"), ("row=5 ","row=6 ")):
            with self.assertRaises(ValueError):
                lab.ingest(self.db,fixture().replace(a,b))
        self.assertEqual(lab.summary(self.db)["captures"],0)

    def test_synthetic_duplicate(self):
        raw=dsp_container.pack_container([(1,0,ca.swizzle_128([0x3ca0]*8))])
        with redirect_stdout(io.StringIO()):
            for name in ("test-a", "test-b", "test-a"):
                lab.index(self.db,Path(name),raw=raw)
        stats=lab.summary(self.db)
        self.assertEqual((stats["files"],stats["images"]),(2,1))
        self.assertEqual(stats["static_slots"],{"openofdm":8})

    @unittest.skipUnless(os.getenv("CEVA_OPENOFDM_FIXTURES"),"optional OpenOFDM inputs absent")
    def test_duplicate_and_code_coverage(self):
        OFDM=Path(os.environ["CEVA_OPENOFDM_FIXTURES"])
        with redirect_stdout(io.StringIO()):
            for path in sorted(OFDM.rglob("dsp_rpc*.bin")):
                lab.index(self.db,path)
                lab.index(self.db,path)
        stats=lab.summary(self.db)
        self.assertEqual(stats["files"],5)
        self.assertEqual(stats["images"],4)
        self.assertEqual(stats["static_slots"],{"openofdm":22987})

if __name__=="__main__":
    unittest.main()
