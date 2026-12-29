# SPDX-License-Identifier: AGPL-3.0-or-later
"""Cross-check only named assembler APIs, without execution or image generation."""
from collections import Counter
from itertools import product
from common import ca, cevax, cells
from cevax.codec import EncodeError

def cases():
    v=[f"vi{i}[0]" if i<12 else f"vo{i-12}[0]" for i in range(16)]
    for name in ("vadd16","vsub16","vadd32","vsub32","vand","vxor"):
        for a,b,d in product(range(16),repeat=3):
            yield "VB."+name+"{8op}",(v[a],v[b],v[d]),ca.enc_vb_alu(name,a,b,d)
    for a,d,c,lg in product(range(16),range(16),range(4),(False,True)):
        for name,fn in (("vshift",ca.enc_vb_vshift),("vshiftw",ca.enc_vb_vshiftw)):
            yield "VB."+name+("{8op,lg}" if lg else "{8op,ar}"),(v[a],f"vc{c}",v[d]),fn(a,c,d,logical=lg)
    for a,b,d in product(range(12),repeat=3):
        for conj in (False,True):
            yield "VA.vmpyxp"+("{8op,conj}" if conj else "{8op}"),(v[a],v[b],v[d]),ca.enc_va_vmpyxp(a,b,d,conj)

def sweep():
    counts=Counter()
    examples={}
    for family,operands,op in cases():
        source=family+" "+",".join(operands)
        text,size=ca.decode_one(op,0,0)
        if size!=len(op) or "".join(text.split())!=source.replace(" ",""):
            status="decoder mismatch"
            detail=text.strip()
        else:
            try:
                other=list(cevax.encode(source))
            except EncodeError:
                status="one encoder"
                detail=""
            else:
                status="agree" if op==other else "encoder mismatch"
                detail=cells(other)
        key=family,status
        counts[key]+=1
        examples.setdefault(key,(source,cells(op),detail))
    for key,n in sorted(counts.items()):
        yield (*key,n,*examples[key])
