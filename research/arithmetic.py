# SPDX-License-Identifier: AGPL-3.0-or-later
"""Only the explicit arithmetic cases below are executed, in CevaSim."""
from common import ca, cs, cells, require, arith
import struct

def pack(lo, hi):
    return ((hi & 65535)<<16) | (lo & 65535)

def halves(w):
    return struct.unpack("<hh",struct.pack("<I",w))

def evaluate(op, x, y, shift=0, mode=1, zero_model=False):
    asm=ca.CevaAsm(0x2c0)
    asm.emit(op)
    asm.nop(8)
    asm.halt()
    _,words=asm.finalize()
    sim=cs.CevaSim(words,base_addr=0x2c0,strict_timing=True,check_vps0=not zero_model)
    sim.vreg[0],sim.vreg[1]=x[:],y[:]
    sim.vc[0]=shift & 0xffffffff
    sim.vux=1
    sim.vlbf.update(vps0=mode,vmsn0=3,vsatmod=15,vrndx=0,vrndv=0)
    sim.run(max_packets=16)
    require(sim.halted and not sim.hazards,"arithmetic case failed to halt cleanly")
    return sim.vreg[4]

def check():
    x=[pack(a,b) for a,b,_,_ in arith.PAIRS]
    y=[pack(c,d) for _,_,c,d in arith.PAIRS]
    results=[]
    def test(name,op,ref,**opts):
        got=evaluate(op,x,y,**opts)
        require(got==ref,f"model disagreement: {name} {cells(op)} {opts}")
        results.append((name,cells(op),opts,ref))
    for name,fn in (("vadd16",int.__add__),("vsub16",int.__sub__),
                    ("vadd32",int.__add__),("vsub32",int.__sub__),
                    ("vand",int.__and__),("vxor",int.__xor__)):
        if name.endswith("16"):
            ref=[pack(fn(a,c),fn(b,d)) for a,b,c,d in arith.PAIRS]
        else:
            ref=[fn(a,b)&0xffffffff for a,b in zip(x,y)]
        test("VB."+name,ca.enc_vb_alu(name,0,1,4),ref)
    for width,enc in ((16,ca.enc_vb_vshiftw),(32,ca.enc_vb_vshift)):
        for logical in (False,True):
            for shift in (-15,-8,-4,-3,-1,0,1,6,8,15):
                def move(v):
                    mask=(1<<width)-1
                    if logical: v &= mask
                    return (v << shift if shift>=0 else v >> -shift)&mask
                ref=[pack(*(move(h) for h in halves(w))) if width==16
                     else move(w if w<2**31 else w-2**32) for w in x]
                test("VB.vshiftw" if width==16 else "VB.vshift",
                     enc(0,0,4,logical=logical),ref,shift=shift)
    for mode,right in ca.VPS0_SHIFT_TABLE.items():
        for conj in (False,True):
            def multiply(a,b,c,d):
                if right is None: return 0
                sign=-1 if conj else 1
                return pack((a*c-sign*b*d)>>right,(b*c+sign*a*d)>>right)
            test("VA.vmpyxp",ca.enc_va_vmpyxp(0,1,4,conj=conj),
                 [multiply(*p) for p in arith.PAIRS],mode=mode,zero_model=right is None)
    return results

def replay_probe():
    # Regenerate the local, fixed diagnostic. Image bytes and log contents are
    # never treated as instructions. No DMA, mailbox or device access.
    asm=ca.CevaAsm(0x2c0)
    asm.vec_init()
    arith.emit(asm,0x27000)
    asm.halt()
    _,words=asm.finalize()
    sim=cs.CevaSim(words,base_addr=0x2c0,strict_timing=True,check_vps0=False)
    sim.load_bytes(0x27000+arith.BASE,arith.EXTRA)
    sim.run(max_packets=1024)
    require(sim.halted and not sim.hazards,"probe replay incomplete")
    raw=sim.dump_bytes(0x27000+arith.BASE,len(arith.EXTRA))
    require(raw.startswith(arith.DATA+arith.GUARD) and raw.endswith(arith.GUARD),
            "probe touched input or guard")
    out=list(map(list,struct.iter_unpack("<16I",raw[len(arith.DATA)+64:-64])))
    require(out==arith.expected(),"probe result differs from scalar reference")
    return out

def gaps():
    # These are already present in the assembler. This routine only checks
    # whether each exact arithmetic form has a working simulator handler.
    cases=[ca.enc_va_vsqax(0,1),ca.enc_va_vsqacx(0,12),ca.enc_vb_vclr(12),
           ca.enc_vb_vaddint(0), ca.enc_va_vmpy_vi1_vi2_vi4(),
           ca.enc_va_vmpy_vi1_vi2_vi4(2,True)]
    for op in cases:
        text,n=ca.decode_one(op,0,0)
        require(n==len(op),"decoder length disagreement")
        try:
            evaluate(op,[1]*16,[2]*16,mode=0)
            status="accepted, semantics unverified"
        except cs.SimError as exc:
            if "Unsupported instruction" not in str(exc):
                raise
            status="unsupported"
        yield (text.strip(),cells(op),status)
