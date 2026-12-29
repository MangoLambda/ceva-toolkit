# SPDX-License-Identifier: AGPL-3.0-or-later
"""Only run two fixed, assembler-generated VB.vshiftw forms in CevaSim."""
import struct
from common import ca, cs, cells, require

def check():
    # Multiplication by an odd number permutes the complete 16-bit domain.
    # Adjacent halfwords differ in sign and magnitude across the sweep.
    inputs=[((i*40503+12345) & 65535)-32768 for i in range(65536)]
    groups=[inputs[i:i+32] for i in range(0,len(inputs),32)]
    vectors=[struct.unpack("<16I",struct.pack("<32h",*g)) for g in groups]
    results={}
    for vc,encoding in enumerate(("BFDA 135C","BFDA 335C")):
        op=ca.enc_vb_vshiftw(10,vc,9)
        require(cells(op)==encoding,"assembler mapping changed")
        sim=cs.CevaSim(op,base_addr=0x1000,strict_timing=True)
        sim.vux=1
        for shift in range(-15,16):
            # Keep the two selectors different, including at shift zero.
            sim.vc[1-vc]=1 if shift==0 else 0
            sim.vc[vc]=shift & 0xffffffff
            for group,vector in zip(groups,vectors):
                sim.vreg[10]=list(vector)
                sim.run(max_packets=sim.pkt+2)
                got=struct.unpack("<32H",struct.pack("<16I",*sim.vreg[9]))
                expected=tuple((x*2**max(shift,0)//2**max(-shift,0))%65536 for x in group)
                require(got==expected,f"{encoding} shift {shift} failed on {group}")
        require(not sim.hazards and sim.pkt==len(groups)*31,"unexpected execution trace")
        results[encoding]=sim.pkt*32
    return results

if __name__=="__main__":
    print(check())
