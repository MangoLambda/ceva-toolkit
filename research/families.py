# SPDX-License-Identifier: AGPL-3.0-or-later
"""Offline N3 vector evidence. No execution or encoding of unidentified operations."""
import argparse
import csv
import json
import re
import struct
from collections import Counter
from pathlib import Path

from common import ca, cells, dsp_container, require, sha
from scan import joined_records, survey
from stock_report import N3
from packet_forms import extension_fits


def dispatch(items, packets):
    """Check the two read-only selector tables against the referenced packets."""
    mapping = {pc:entries for pc,_,entries in packets}
    blocks = list(joined_records(items,2))
    result = []
    for base,count in [(0x4b80,13),(0x4bb4,17)]:
        addresses, = [struct.unpack_from(f"<{count}I",b,base-a) for a,b in blocks
                      if a <= base and base+4*count <= a+len(b)]
        for i,pc in enumerate(addresses):
            entries = mapping[pc]
            values = [op[1]&255 for _,op in entries if len(op)==2 and
                      op[0]==0xbff5 and op[1]>>8==0xc6]
            require(len(values)==1 and any(re.match(r"SQ\.br 0x00025c66\b",text)
                   for (_,text),_ in entries), "unexpected vps0 table target")
            mode = values[0]
            result.append((hex(base),i,hex(pc),mode,ca.VPS0_SHIFT_TABLE.get(mode)))
    return result


def _count(fits):
    return dict(Counter(f["family"]+" "+f["source"] for f in fits))


def context(packets):
    """Count lexical neighbors, never inferring execution or branch outcomes."""
    op_rows=[[op for _,op in es] for _,_,es in packets]
    def where(key):
        return [i for i,row in enumerate(op_rows) if key in row]
    def nearby(i,n):
        return (name for _,_,es in packets[i+1:i+1+n] for (_,name),_ in es)
    def has(i,n,mnemonic):
        return any(t.startswith(mnemonic) for t in nearby(i,n))

    first=where([0xbff5,0x8800])
    second=where([0xbff5,0x8802])
    reset=where([0xbff5,0x8600])
    setup=[i for i in first if i+6 in second and packets[i+6][0]-packets[i][0]==28]
    ends=[i for i in second if i+2 in reset]
    af=[i for i,row in enumerate(op_rows) if any(o[0]==0xaf85 for o in row)]
    variants={}
    for lead in (0xbfd0,0xbf50,0xbf90):
        idx=where([lead,0x121c])
        variants[hex(lead)]=dict(sites=len(idx),with_af85=len(set(idx)&set(af)),
            adjacent_nibbles=[o[1]&15 for i in idx for o in op_rows[i+1]
                              if len(o)==2 and o[0]==0xb680 and o[1]&0xfff0==0x2210])
    square=Counter()
    distances=[]
    for i,(_,_,es) in enumerate(packets):
        for (_,text),op in es:
            if text.startswith("VA.vsqax{"):
                src,dst=(op[1]>>11)&15,op[1]&15
                square["vsqax"]+=1
                if max(src,dst)<12 and ca.enc_va_vsqax(src,dst)==op:
                    square["vsqax_roundtrip"]+=1
                # Match a destination to either source of the following add.
                name=ca.format_vreg(dst)
                for j in range(i+1,min(len(op_rows),i+10)):
                    if any(t.startswith("VB.vadd32{") and name in t.rsplit(",",1)[0]
                           for (_,t),_ in packets[j][2]):
                        distances.append(j-i)
                        break
            elif text.startswith("VA.vsqacx{"):
                square["vsqacx"]+=1
                if ca.enc_va_vsqacx((op[1]>>8)&15,12+(op[1]&3))==op:
                    square["vsqacx_roundtrip"]+=1
                if has(i,7,"VB.vaddint{"):
                    square["vsqacx_near_vaddint"]+=1
    return dict(
        mode_writes=dict(field_88_zero=len(first),field_88_two=len(second),field_86_zero=len(reset),
                         setup_pairs=len(setup),restore_pairs=len(ends),
                         restore_within_8_of_ret=sum(has(i+2,8,"ret") for i in ends),
                         separate_roles=not bool({i+6 for i in setup}&set(ends))),
        af85_count=len(af),bf_variants=variants,square=dict(square),
        vsqax_to_matching_add32=distances,
        mode_to_vsqax={str(v):[hex(packets[i][0]) for i in where([0xbff5,0xc600|v])
                               if has(i,9,"VA.vsqax{")] for v in (6,29)})


def _save(path,header,rows):
    with path.open("w",encoding="utf8",newline="") as stream:
        writer=csv.writer(stream)
        writer.writerow(header)
        writer.writerows(rows)


def evidence(raw, folder):
    require(sha(raw)==N3,"expected the N3 01.00.0900 plaintext")
    items,_=dsp_container.parse_container(raw)
    spans=[]
    survey(raw,"bllk-joined",on_section=lambda a,w,p:spans.append((a,p)))
    require([a for a,_ in spans]==[0,0x73340000],"unexpected N3 code layout")
    packets=spans[0][1]
    folder.mkdir(exist_ok=True,parents=True)
    found=[dict(pc=hex(pc),**fit) for pc,packet,_ in packets for fit in extension_fits(packet)]
    controls=[fit for _,packet,_ in packets for fit in extension_fits(packet,reverse=True)]
    table=dispatch(items,packets)
    _save(folder/"vps0_dispatch.csv",["table","index","pc","vps0","archived_right_shift"],table)
    header=["pc","family","source","observed","inferred","description","roundtrip"]
    _save(folder/"family_fits.csv",header,([r[k] for k in header] for r in found))
    result=dict(fits=_count(found),swapped_pairs=_count(controls),neighbors=context(packets))
    # A strict subset of the direct anchors excludes all packets with a
    # packed prefix, even if the actual three-cell encoding appears verbatim.
    explicit={cells(op) for _,packet,es in packets for (_,t),op in es
              if t.startswith("VB.vaddsub16{") and cells(op) in packet}
    anchors={cells(op) for _,packet,es in packets if "F6C" not in packet
             for (_,t),op in es if t.startswith("VB.vaddsub16{") and cells(op) in packet}
    adjacent={r["inferred"] for r in found if r["source"]=="adjacent" and r["family"]=="VB.vaddsub16"}
    for name,records in [("normal",found),("swapped",controls)]:
        packed=[r["inferred"] for r in records if r["source"]=="packed" and r["family"]=="VB.vaddsub16"]
        result[name+"_comparison"]=dict(packed=len(packed),distinct=len(set(packed)),
                                       anchors=len(anchors),strict=sum(x in anchors for x in packed),
                                       explicit=sum(x in explicit for x in packed),
                                       explicit_or_adjacent=sum(x in explicit|adjacent for x in packed))
    (folder/"families.json").write_text(json.dumps(result,indent=2)+"\n",encoding="utf8")
    return result


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("n3",type=Path)
    p.add_argument("folder",type=Path)
    args=p.parse_args()
    print(json.dumps(evidence(args.n3.read_bytes(),args.folder),indent=2))
