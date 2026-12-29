# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read-only N3 0900 / public G3 pattern comparison. Writes private reports only."""
import argparse
from collections import Counter
import csv
import io
import json
import math
from pathlib import Path
import struct

from common import cells, cevax, dsp_container, require, sha
from scan import classify, joined_records, survey

N3="b1b0892e62a2e37c89ad0a27ac0712d62c9768349c77e50bdd41ea90cf156eda"
G3="48a3c47d4c3f0b6ce70938e64bbd38b5a46309d5115884428e45823c52d5bf4d"


def write(folder,name,columns,rows):
    with (folder/(name+".csv")).open("w",encoding="utf8",newline="") as f:
        out=csv.writer(f)
        out.writerow(columns.split())
        out.writerows(rows)


def hits(pattern,words,boundaries):
    """Count overlaps, distinguishing raw occurrences from whole packet runs."""
    for i in range(len(words)-len(pattern)+1):
        if words[i]==pattern[0] and words[i:i+len(pattern)]==pattern:
            yield i,i in boundaries,i in boundaries and i+len(pattern) in boundaries


def compare(g3,spans,slot_counts,folder):
    require(sha(g3)==G3,"unexpected G3 input; use the pinned boundary-v2 CSV")
    rows,entries=[],[]
    for row in csv.DictReader(io.StringIO(g3.decode("utf8"))):
        rank=int(row["rank"])
        pattern=[int(v,16) for v in row["pattern_cells"].split()]
        widths=list(map(int,json.loads(row["dominant_entry_lengths"])[0][0].split("+")))
        require(sum(widths)==len(pattern) and min(widths)>0,"bad published split")
        pos=0
        for n in widths:
            op=pattern[pos:pos+n]
            kind,text=classify(op,int(row["example_addr"],16)+2*pos)
            entries.append((rank,pos,cells(op),kind,text,slot_counts[cells(op)]))
            pos+=n
        matches=[]
        for base,words,packets in spans:
            bounds={(pc-base)//2 for pc,_,_ in packets}|{len(words)}
            matches.extend((hex(base+2*i),start,whole) for i,start,whole in hits(pattern,words,bounds))
        rows.append((rank,row["pattern_cells"],row["total_occurrences"],len(matches),
                     sum(x[1] for x in matches),sum(x[2] for x in matches),
                     next((pc for pc,_,ok in matches if ok),"")))
    require(len(rows)==150 and len(entries)==221,"unexpected pattern count")
    write(folder,"g3_runs","rank cells g3_hits n3_raw n3_start n3_whole first_whole_pc",rows)
    write(folder,"g3_entries","rank cell_offset cells classification description n3_exact_normalized_slots",entries)
    return {key:sum(r[col]>0 for r in rows) for key,col in
            (("raw",3),("at_packet_start",4),("whole_packet_runs",5))}


def tables(items,packets,folder):
    data=list(joined_records(items,2))
    refs=[]
    for name,addr,fn in (("cos",0x1ae58,lambda i:math.cos(i*math.pi/2048)),
                         ("asin",0x1b65c,lambda i:math.asin(i/1024))):
        block,=[b[addr-a:addr-a+2050] for a,b in data if a<=addr and addr+2050<=a+len(b)]
        expected=tuple(round(16384*fn(i)) for i in range(1025))
        require(struct.unpack("<1025h",block)==expected,f"{name} table mismatch")
        for j,(pc,packet,entries) in enumerate(packets):
            for (kind,t),op in entries:
                if kind!="openofdm" or not t.startswith(f"SC.mov #0x{addr:08x},"):
                    continue
                alt,size=cevax.decode(op,pc=pc)
                require(size==len(op) and list(cevax.encode(alt,pc=pc))==op and
                        alt.lower().replace(" ","")==t.lower().replace(" ","").replace("0x0001","0x1"),
                        "table address decoder disagreement")
                following=" | ".join(desc for (_,desc),_ in packets[j+1][2]) if j+1<len(packets) else ""
                refs.append((name,hex(addr),hex(pc),t,alt,following))
    write(folder,"q14_tables","table address packet_pc primary community following_packet",refs)
    return dict(Counter(r[0] for r in refs))


def vector_context(packets,folder):
    fields,clusters=[],[]
    for i,(pc,packet,entries) in enumerate(packets):
        words=[op for _,op in entries]
        names=[desc for (_,desc),_ in entries]
        for (kind,desc),op in entries:
            if not desc.startswith("VB.vlbf "):
                continue
            # Stop at the next write to this same field. No predicted control flow.
            nearby=[]
            for other_pc,_,others in packets[i+1:i+25]:
                if any(o[0]==0xbff5 and len(o)==2 and o[1]>>8==op[1]>>8 for _,o in others):
                    break
                nearby.extend(f"{other_pc:#x} {d}" for (_,d),_ in others
                              if d.startswith(("VA.","VB.")) and not d.startswith("VB.vlbf"))
            fields.append((hex(pc),f"0x{op[1]>>8:02X}",op[1]&255,kind,desc,
                           " | ".join(names)," | ".join(nearby[:4])))
        # Syntactic groupings of existing observations, never opcode assignments.
        a=any(len(o)==2 and o[0]&0xfff8==0x96a0 for o in words)
        b=any(len(o)==2 and o[0]==0xbff2 and o[1]>>12==13 for o in words)
        c=any(len(o)==2 and o[0]==0xaf85 for o in words)
        d=[0xbfd0,0x121c] in words
        if a or b or c or d:
            clusters.append((hex(pc),int(a),int(b),int(c),int(d),packet," | ".join(names)))
    write(folder,"vector_fields","pc field value status description same_packet next_vector_ops",fields)
    write(folder,"clusters","pc group_96A0_7 group_BFF2_D group_AF85 group_BFD0_121C packet descriptions",clusters)
    return dict(placeholder_fields=len({r[1] for r in fields if r[3]=="placeholder"}),
                vps0_values=sorted({r[2] for r in fields if r[1]=="0xC6"}),
                group_96A0_7=sum(r[1] for r in clusters),group_BFF2_D=sum(r[2] for r in clusters),
                paired=sum(r[1]*r[2] for r in clusters))


def report(raw,g3,folder):
    require(sha(raw)==N3,"expected N3 01.00.0900 plaintext")
    items,_=dsp_container.parse_container(raw)
    code=list(joined_records(items,1))
    require([(a,len(b)) for a,b in code]==[(0,168160),(0x73340000,1312)],"layout changed")
    spans,notes=[],[]
    n,counts,_=survey(raw,"bllk-joined",notes=notes,on_section=lambda *s:spans.append(s))
    folder.mkdir(exist_ok=True,parents=True)
    slots=Counter()
    for (_,_,op),count in counts.items():
        slots[op]+=count
    boundaries={r.dst_addr for r in items if r.sec_type==1}
    crossing=[(hex(pc),hex(p),text) for _,_,section in spans for pc,text,_ in section
              for p in range(pc+2,pc+2*len(text.split()),2) if p in boundaries]
    write(folder,"crossings","pc boundary packet",crossing)
    write(folder,"packet_review","pc kind cells description packet",
          ((hex(pc),kind,enc,t,pkt) for pc,kind,enc,t,_,pkt in notes
           if kind in ("extension_fit","unassigned_prefix")))
    stats=dict(sha256=N3,code_sha256=[sha(b) for _,b in code],packets=n,crossings=len(crossing),
               annotations=dict(Counter(r[1] for r in notes)),
               g3_matches=compare(g3,spans,slots,folder),
               table_refs=tables(items,spans[0][2],folder),
               main_vectors=vector_context(spans[0][2],folder))
    (folder/"stock.json").write_text(json.dumps(stats,indent=2)+"\n",encoding="utf8")
    return stats


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("n3","g3_csv","output"):
        p.add_argument(name,type=Path)
    args=p.parse_args()
    print(report(args.n3.read_bytes(),args.g3_csv.read_bytes(),args.output))
