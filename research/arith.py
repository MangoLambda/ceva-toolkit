# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fixed, finite arithmetic probes. No transport and no arbitrary instruction input."""
import struct

MODES = (1, 6, 7, 11, 12, 13, 14, 15, 16, 1)
PAIRS = [(32767,-32768,-32768,32767), (-32768,-32768,-32768,-32768),
         (17655,-31841,20362,-10722), (1,-3,7,1), (-1,1,1,0), (127,-128,63,31),
         (0,0,0,0), (-32768,0,1,0), (109,-119,19,17), (0,1,1,0),
         (1,0,1,0), (-1,-1,-1,-1), (-16385,16385,7,9), (3,-5,-11,23),
         (32767,32766,1,-1), (-32767,32766,16384,-8192)]
BASE = 2176
DATA = b''.join(struct.pack("<hh", *v[k:k+2]) for k in (0,2) for v in PAIRS)
DATA += b''.join(struct.pack("<I", c)*16 for c in (4096,2048))
GUARD = bytes([0xa5])*64
ROWS = len(MODES)+4
EXTRA = DATA + GUARD + bytes([0xcc])*(64*ROWS) + GUARD
OFFSET = BASE + len(DATA)
assert BASE + len(EXTRA) <= 4096-64

def expected():
    shifts = {1:15, 11:8, 12:7, 13:6, 14:5, 15:4}
    result = []
    for mode in MODES:
        def product(a,b,c,d):
            if mode not in shifts:
                return 0  # simulator prediction only
            k = shifts[mode]
            return (((b*c-a*d)>>k)&65535)<<16 | (((a*c+b*d)>>k)&65535)
        result.append([product(*v) for v in PAIRS])
    for shift in (3,4):
        for pos in (2,0):
            result.append([((v[pos]>>shift)&65535) | (((v[pos+1]>>shift)&65535)<<16) for v in PAIRS])
    return result

def emit(a, ctrl):
    from common import ca
    assert ctrl == 0x27000
    a.label("arith")
    a.mov32_r(ctrl+BASE, 0)
    a.mov32_r(ctrl+OFFSET+64, 1)
    a.mov32_r(64, "s0")
    a.nop(6)
    a.vlddw(0,0,mode="s0")
    a.vlddw(0,1,mode="s0")
    a.vlbf(3,"vmsn0")
    for mode in MODES:
        a.vlbf(mode,"vps0")
        a.nop(6)
        a.vmpyxp_conj(0,1,4)
        a.nop(6)
        a.vstdw(4,1,mode="s0")
        a.nop(3)
    for k,vc in ((3,2),(4,0)):
        a.vlddw(0,11,mode="s0")
        a.vmovi(-k,vc)
        a.nop(7)
        # Same VA/VB packet as CEVA21. Capture the first dependent XOR
        # at distance five against zero, plus the independent X result.
        a.vxor(6,6,6)
        a.nop(3)
        a.pkt(ca.enc_va_vmpyxp(1,11,7), ca.enc_vb_vshiftw(0,vc,8))
        a.nop(4)
        a.vxor(7,6,7)
        a.nop(5)
        a.vstdw(7,1,mode="s0")
        a.vstdw(8,1,mode="s0")
        a.nop(4)
    a.label("arith_end")
