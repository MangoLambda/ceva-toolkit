# SPDX-License-Identifier: AGPL-3.0-or-later
"""Independent structural controls. No device or external input required."""
import unittest

from common import ca, cells
from packet_forms import extension_fits
from scan import survey
import struct


def pair(left,right):
    return [0xf6c0|(left>>6), ((left&63)<<10)|right]


class Extensions(unittest.TestCase):
    def test_packed_evidence_keeps_baseline(self):
        op=ca.enc_vb_vaddsub16(2,7,5,9)
        packet=pair(op[2]&1023,0x42)+op[:2]+[0x8760,0x4040]
        notes=[]
        _,counts,_=survey(struct.pack("<6H",*packet),"cells",notes=notes)
        self.assertEqual([r[2] for r in notes if r[1]=="packed_fit"],[cells(op)])
        self.assertTrue(any(k[0]=="unresolved" for k in counts))
        self.assertFalse(any(k[1]=="VB.vaddsub16" for k in counts))

    def test_pair_both_orders_and_distinct_registers(self):
        for first,second in [(ca.enc_vb_vaddsub16(2,7,5,9),ca.enc_va_vmpyxp(4,1,3)),
                             (ca.enc_va_vmpyxp(5,6,2,conj=False),ca.enc_vb_vaddsub16(1,4,8,2))]:
            packet=cells(pair(first[2]&1023,second[2]&1023)+first[:2]+second[:2]+[0x3ca0])
            fits=extension_fits(packet)
            self.assertEqual([r["inferred"] for r in fits],[cells(first),cells(second)])
            self.assertTrue(all(r["roundtrip"] for r in fits))
            self.assertNotEqual(fits,extension_fits(packet,reverse=True))

    def test_rejects_reserved_registers_and_unmatched_layouts(self):
        valid=cells(pair(0xe0,0x12)+[0xd6a8,0x0211,0x8760,0x4040])
        self.assertEqual(len(extension_fits(valid)),1)
        for value in [valid.replace("0211","021F"),valid.replace("0211","0231"),
                      valid.replace("0211","0F11"),valid.replace("D6A8","D6AE"),
                      valid.replace("F6C3","F6C0"),valid.replace("F6C3","F60C"),
                      valid.split(" 8760")[0],"","3D01","3D4C F6C0 1234"]:
            self.assertEqual(extension_fits(value),[],value)

    def test_nibble_pair_is_not_an_operation(self):
        p=cells(pair(0x6f,0x11)+[0xd6a1,0x890e,0x8760,0x4040])
        fit,=extension_fits(p)
        self.assertFalse(fit["roundtrip"])
        self.assertEqual(fit["family"],"96A_pair")
        self.assertFalse(extension_fits(p.replace("890E","890C")))
        self.assertFalse(extension_fits(p,reverse=True))

    def test_ambiguous_and_adjacent(self):
        v=ca.enc_vb_vaddsub16(0,1,0,1)
        packed=pair(v[2]&1023,0x42)
        amb=cells([0xfbff,0x1100]+packed+[0xf3b4,0x1111]+v[:2]+[0x8760,0x4040])
        self.assertEqual(extension_fits(amb)[0]["source"],"prefix_ambiguous")
        self.assertEqual(extension_fits(amb.replace("F3B4","F3B5")),[])
        adjacent=cells([0x3d0c]+pair(0x02,0x03)+[0xc740,0x4000,0xe741,0x4010]+v+[0x3ca0])
        self.assertEqual(extension_fits(adjacent)[0]["source"],"adjacent")
        self.assertFalse(extension_fits(adjacent.replace("38E1","3881")))


if __name__=="__main__":
    unittest.main()
