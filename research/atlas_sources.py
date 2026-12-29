# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read pinned public tables as data. Architecture-crossing clues stay separate."""
from collections import defaultdict
import csv
import io
import lzma

from common import ca, cells, require
from packet_forms import _layout, extension_fits
from sources import public_tables


def g3_patterns(folder):
    import json
    ranks=defaultdict(set)
    with (folder/"g3-v2.csv").open(encoding="utf8") as f:
        rows=list(csv.DictReader(f))
    total=0
    for row in rows:
        seq=[int(c,16) for c in row["pattern_cells"].split()]
        start=0
        for width in map(int,json.loads(row["dominant_entry_lengths"])[0][0].split("+")):
            op=seq[start:start+width]
            ranks[cells(op)].add(int(row["rank"]))
            if len(op)==2 and op[0]&0x8000:
                ranks[cells([op[0]&0xbfff,op[1]])].add(int(row["rank"]))
            start+=width
            total+=1
        require(start==len(seq),"bad G3 split")
    require(total==221 and len(rows)==150,"G3 revision changed")
    return ranks


def cross_profile(folder, forms):
    # Only use exact entries in the external table. Never extrapolate the
    # missing 255 out of 256 second-cell values from the sampled 32-bit table.
    targets={int(s.replace(" ",""),16):s for s in forms
             if len(s)==4 and int(s,16)<32768 or len(s)==9 and s.endswith("00")}
    results={}
    for name in ("insn_16.txt","insn_32_0x100.txt.xz"):
        read=lzma.open if name.endswith(".xz") else open
        with read(folder/name,"rb") as f:
            for line in f:
                key,_,text=line.partition(b" ")
                code=targets.get(int(key,16))
                if code and not text.startswith(b"undef"):
                    results[code]=text.split()[0].decode("ascii",errors="replace")
    return results


def stride(v,w,ext):
    """Invert the public vlddw encoder, then insist on a byte-exact round trip."""
    if v&0xdfc0!=0xc740 or w&0x7fc7!=0x4000 or ext&0xfc00!=0x3800:
        return None
    reg=((v>>3)&3)*4+(v&1)*2+(w>>15)
    if reg>=12:
        return None
    imm=((ext&1023)<<2)|((v>>1)&3)
    offset=(imm-4096 if imm>=2048 else imm)*16
    op=ca.enc_vlddw((w>>3)&7,reg,unit=(v>>13)&1,imm=offset)
    if op!=[v,w,ext]:
        return None
    desc,n=ca.decode_one(op,0,0)
    if n==3 and ".vlddw" in desc:
        return desc.strip()
    return None


def norm(v,w):
    return cells([v&0xbfff,w])


def contextual(packet, reverse=False):
    """Yield (normalized slot, reconstruction, proposed operation, reason)."""
    found=[]
    if "F6C" in packet:
        for fit in extension_fits(packet,reverse=reverse):
            v,w=[int(x,16) for x in fit["observed"].split()]
            found.append((norm(v,w),fit["inferred"],fit["description"],fit["source"]))
        layout=_layout(packet)
        if layout:
            pairs, fields, _, prefix=layout
            for i,(v,w) in enumerate(pairs[:len(fields)]):
                tail=0x3800|fields[i ^ int(reverse)]
                desc=stride(v,w,tail)
                if desc:
                    found.append((norm(v,w),cells([v,w,tail]),desc,
                                  "prefix_ambiguous" if prefix else "packed"))
    if not reverse and packet.startswith("3D"):
        words=[int(s,16) for s in packet.split()]
        n=1+2*(words[0]&7)
        if n>=3 and n+1<len(words) and words[n]&0xfc00==0x3800:
            v,w,tail=words[n-2:n+1]
            desc=stride(v,w,tail)
            if v==0xfff2 and w>>12==13 and tail&0xfff0==0x38e0:
                enc=ca.enc_vb_vaddsub16((w>>8)&15,(w>>4)&15,w&15,tail&15)
                if enc==[v,w,tail]:
                    desc=ca.decode_one(enc,0,0)[0].strip()
            if desc:
                found.append((norm(v,w),cells([v,w,tail]),desc,"adjacent"))
    return list(dict.fromkeys(found))
