# SPDX-License-Identifier: AGPL-3.0-or-later
"""Synthetic controls for the private static report. No device or network."""
from collections import Counter, defaultdict
import unittest

from atlas import related_context, forms_for_packet
from atlas_hints import rare_hint, vector_hint
from atlas_sources import contextual, stride
from common import ca, cells
from prefix_leads import prefix_hint
from public_matches import public_match
from scalar_leads import scalar_hint


class AtlasTests(unittest.TestCase):
    def test_signed_offsets(self):
        for unit in (0,1):
            for reg in range(12):
                for step in (-32768,-208,-16,0,16,80,32752):
                    op=ca.enc_vlddw(3,reg,unit=unit,imm=step)
                    self.assertIn(f"LS{unit}.vlddw",stride(*op))
                    self.assertIsNone(stride(op[0],op[1]^1,op[2]))
                    self.assertIsNone(stride(op[0],op[1],0x3e01))

    def test_extension_order(self):
        op=ca.enc_vb_vaddsub16(1,2,3,4)
        load=ca.enc_vlddw(1,3,unit=1,imm=-80)
        a,b=op[2]&1023,load[2]&1023
        packet=cells([0xf6c0|(a>>6),((a&63)<<10)|b]+op[:2]+load[:2]+[0x8760,0x4000])
        fits=contextual(packet)
        self.assertEqual([z[1] for z in fits],[cells(op),cells(load)])
        self.assertNotEqual([z[1] for z in contextual(packet,reverse=True)],[cells(op),cells(load)])
        self.assertIsNone(public_match(fits[0][0]))
        self.assertTrue(public_match(fits[0][1]))

    def test_store_extension_needs_continuation(self):
        es=[(("openofdm","store"),[0x87c1,0x4000]),(("unresolved","?"),[0x3e01])]
        self.assertFalse(forms_for_packet("3D09 87C1 4000 0151 3E01",es))
        self.assertIn("vi9",forms_for_packet("3D09 C7C1 4000 0151 3E01",es)["3E01"][0][1])

    def test_hypothesis_scope(self):
        self.assertEqual(rare_hint("6640")[2],"high")
        self.assertIn("pr1",rare_hint("6E40")[1])
        self.assertEqual(rare_hint("2F12")[2],"unknown")
        self.assertIn("upper",scalar_hint("B391 0462")[1])
        self.assertIn("fields",prefix_hint("B6CF FFFF")[1])
        self.assertEqual(vector_hint("96A1 880C")[2],"medium")
        self.assertFalse(public_match("3C81"))

    def test_exclude_own_repeats(self):
        counts=defaultdict(Counter)
        groups={("unresolved",code):[0]*20 for code in ("1000","1001","1100")}
        counts["unresolved","1000"][1,"SQ.call"]=16
        model=related_context(groups,counts)
        self.assertNotIn("1000",model)
        self.assertIn("16/20",model["1001"])


if __name__=="__main__":
    unittest.main()
