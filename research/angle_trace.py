# SPDX-License-Identifier: AGPL-3.0-or-later
"""Static N3 angle/table evidence. No firmware execution, device I/O or code export."""
import argparse
from collections import Counter
import json
import math
from pathlib import Path
import struct

from common import ca, cevax, dsp_container, require, sha
from scan import joined_records, survey
from stock_report import N3


def sinc(i):
    t=math.pi*i/512
    return math.sin(t)/t if t else 1


TABLES={
    "cos": (0x1ae58,14,lambda i:math.cos(math.pi*i/2048)),
    "asin": (0x1b65c,14,lambda i:math.asin(i/1024)),
    "sinc": (0x1be60,12,sinc),
}


def verify_tables(spans):
    result={}
    for name,(base,q,fn) in TABLES.items():
        source,=[block[base-a:base-a+2050] for a,block in spans
                 if a<=base and base+2050<=a+len(block)]
        exact=[(1<<q)*fn(i) for i in range(1025)]
        actual=struct.unpack("<1025h",source)
        require(actual==tuple(map(round,exact)),f"{name} changed")
        result[name]={"address":hex(base),"samples":len(actual),"q":q,
                      "max_error_lsb":max(abs(a-b) for a,b in zip(actual,exact))}
    return result


def operations(packet):
    return (op for _,op in packet[2])


def check_slot(packet,primary_prefix,expected):
    """Two decoders and a byte-for-byte community reassembly of a selected slot."""
    pc,_,entries=packet
    op,=[o for (_,t),o in entries if t.startswith(primary_prefix)]
    alt,n=cevax.decode(op,pc=pc)
    require(n==len(op) and alt.lower()==expected.lower() and
            list(cevax.encode(alt,pc=pc))==op,f"slot disagreement at {pc:#x}")


def load_shape(op):
    # Candidates only. Width and signedness are unverified on this target.
    if len(op)==1 and op[0]&0xff80==0x4400:
        return (7,(op[0]>>3)&7,"short")
    if len(op)==2 and op[0]&0xd8ff==0x8020 and op[1]&7==3:
        return ((op[0]>>8)&7,(op[1]>>3)&7,"long")
    return None


def address_shape(op):
    if len(op)==2 and op[0]&0xfc7f==0xb049:
        return ((op[0]>>7)&7,op[1]>>10,(op[1]>>5)&31,op[1]&31)
    return None


def field_evidence(packets):
    """Measure candidate register links at each distance including negative controls."""
    pairs=Counter()
    setups=Counter()
    mismatch=[]
    chains=[]
    count=0
    for i,packet in enumerate(packets):
        pc=packet[0]
        for op in operations(packet):
            shape=address_shape(op)
            if not shape:
                continue
            tag,dest,base,index=shape
            count+=int(tag==7)
            matches=[]
            if tag==7:
                for d in range(1,min(6,i+1)):
                    for (_,text),_ in packets[i-d][2]:
                        if text.startswith("SC.mov "):
                            reg=text.split(", ")[-1]
                            setups[d,"pairs"]+=1
                            for key,field in (("index",index),("base",base),("dest",dest)):
                                setups[d,key]+=int(ca.SC_REG_NAMES.get(field)==reg)
            for d,next_packet in enumerate(packets[i+1:i+7],1):
                for following in operations(next_packet):
                    load=load_shape(following)
                    if not load:
                        continue
                    sel,ptr,form=load
                    if tag==7:
                        pairs[d,form,ptr==dest]+=1
                        if d==2 and ptr!=dest:
                            mismatch.append(hex(pc))
                    if d>=2 and (tag,dest)==(sel,ptr):
                        matches.append(hex(next_packet[0]))
            if base in (13,26) and (0x21772<=pc<=0x21902 or
                    0x22172<=pc<0x22292 or 0x228a2<=pc<=0x232b2):
                chains.append(dict(pc=hex(pc),tag=tag,dest=dest,base=base,index=index,
                                   nearby_matches=matches))
    return {"b3c9_sites":count,"distance2_mismatches":mismatch,
            "earlier_moves":{d:{k:setups[d,k] for k in ("pairs","index","base","dest")}
                             for d in range(1,6)},
            "pairs_by_distance":{d:{form:{"matches":pairs[d,form,True],
                "pairs":pairs[d,form,True]+pairs[d,form,False]} for form in ("short","long")}
                for d in range(1,7)},"table_candidates":chains}


def analyze(raw):
    require(sha(raw)==N3,"expected the verified N3 01.00.0900 record file")
    records,_=dsp_container.parse_container(raw)
    tables=verify_tables(list(joined_records(records,2)))
    packets=[]
    survey(raw,"bllk-joined",on_section=lambda a,w,section: packets.extend(section) if a==0 else None)
    at={pc:i for i,(pc,_,_) in enumerate(packets)}
    refs=[]
    for pc,_,entries in packets:
        for name,(base,_,_) in TABLES.items():
            prefix=f"SC.mov #0x{base:08x}, "
            for (_,t),_ in entries:
                if t.startswith(prefix):
                    reg=t[len(prefix):]
                    check_slot(packets[at[pc]],prefix,f"SC.mov #0x{base:x},{reg}")
                    refs.append((hex(pc),name,reg))

    # The community decoder distinguishes delay bits from the predicate, even
    # when the primary prints both packed together as a generic condition.
    anchors={
        0x216d2:("SC.mov","SC.mov r0,g2"),0x216d4:("SC.mov","SC.mov r1,g3"),
        0x2175e:("SC.mov","SC.mov g2,r7"),0x21764:("SC.mov","SC.mov g3,r6"),
        0x2176e:("SQ.bkrep","SQ.bkrep lci0,0x21902"),
        0x21772:("LS0.ld","LS0.ld{dw} (r7),a4"),0x2177e:("LS0.ld","LS0.ld{dw} (r6),a2"),
        0x2178c:("SQ.br","SQ.brr{t,ext} 0x218EE,?pr2"),
        0x217dc:("SQ.call","SQ.call{t,ds1} 0x238EE"),
        0x21806:("S.shift","S.shift{dw,ar} a13,#0xA,a1"),
        0x21812:("S.shift","S.shift{dw,lg} a11,#0xA,a0"),
        0x2182e:("SQ.call","SQ.call{t,ds4} 0x10050"),
        0x2185c:("S.shift","S.shift{dw,lg} a8,#0x16,a1"),
        0x21870:("S.shift","S.shift{dw,lg} a9,#0x16,a0"),
        0x218b2:("SQ.call","SQ.call{t,ds4} 0x102CE"),
        0x218c6:("LS0.st","LS0.st{dw} a6,(r4)"),
        0x218c8:("SQ.call","SQ.call{t,ds1} 0x238EE"),
        0x218e0:("SQ.br","SQ.brr{t,ext,ds1} 0x218F2"),
        0x218ec:("LS0.st","LS0.st{dw} a5,(r5)"),
        0x218ee:("LS0.st","LS0.st{dw} a4,(r4)"),
        0x218f0:("LS0.st","LS0.st{dw} a2,(r5)"),
        0x2289e:("SQ.bkrep","SQ.bkrep lci0,0x232b2"),
    }
    for pc,names in anchors.items():
        check_slot(packets[at[pc]],*names)
    start,end=at[0x21772],at[0x21902]+1
    require(at[0x218e0]+1==at[0x218ec] and at[0x218b2]+4==at[0x218c6],
            "unexpected delay packet alignment")
    def stats(section):
        entries=[(k,t) for _,_,es in section for (k,t),_ in es]
        return dict(packets=len(section),slots=len(entries),
                    unresolved=sum(k=="unresolved" for k,t in entries),
                    recognized_vector=sum(t.startswith(("VA.","VB.")) for _,t in entries),
                    calls=sum(t.startswith("SQ.call") for _,t in entries))
    paths={"loop":stats(packets[start:end]),
           "pr2_taken":stats(packets[start:at[0x2178c]+1]+packets[at[0x218ee]:end]),
           "pr2_clear":stats(packets[start:at[0x218ec]+1]+packets[at[0x218f2]:end]),
           "cos_sinc_loop":stats(packets[at[0x228a2]:at[0x232b2]+1])}
    return dict(tables=tables,base_loads=refs,checked_anchors=len(anchors),paths=paths,
                fields=field_evidence(packets))


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image",type=Path)
    print(json.dumps(analyze(parser.parse_args().image.read_bytes()),indent=2))
