# SPDX-License-Identifier: AGPL-3.0-or-later
"""Rebuild the private, searchable offline inventory of unresolved N3 slots."""
import argparse
from collections import Counter, defaultdict
import csv
import json
from pathlib import Path
import re

from common import HERE, cells, require, sha
from scan import survey
from stock_report import N3
from atlas_sources import contextual, cross_profile, g3_patterns, public_tables
from atlas_hints import infer
from public_matches import public_match, public_store_extension, audit

KNOWN={"openofdm","community"}
SCOPE={"unresolved":"Unknown slots","hypothesis":"Loop hypothesis",
       "placeholder":"Unnamed fields","unassigned_prefix":"Orphan prefixes"}
LEVELS=("high","medium","low","unknown")
CSV_COLUMNS="encoding scope status family confidence sites packets main_sites loader_sites standalone near_vector near_loop first_pc last_pc hypothesis rationale local_evidence candidate_forms G3_ranks X1622_hint".split()
SITE_COLUMNS="pc section slot encoding scope raw_packet previous3 previous2 previous same_packet next next2 next3 proposed_reconstruction".split()


def short(desc):
    return desc.split()[0].split("{")[0]


def pcstr(pc):
    return f"0x{pc:08X}"


def related_context(groups,examples):
    # Compare variants of the same shape to other unresolved slots of that
    # width. Leave every occurrence of the form being described out of both.
    def shape(code):
        return len(code),code[:2] if len(code)==4 else code[:4]
    bases=defaultdict(Counter)
    base_n=Counter()
    for k,code in groups:
        if k!="unresolved":
            continue
        for group in (shape(code),len(code)):
            bases[group].update(examples[k,code])
            base_n[group]+=len(groups[k,code])
    evidence={}
    for (k,code),occ in groups.items():
        if k!="unresolved":
            continue
        group,width=shape(code),len(code)
        n=base_n[group]-len(occ)
        ref_n=base_n[width]-base_n[group]
        if n<12 or ref_n<12:
            continue
        scores=[]
        for key,total in bases[group].items():
            hit=total-examples[k,code][key]
            base=bases[width][key]-total
            if hit>=6 and 8*hit>=n and hit*ref_n>=2*base*n:
                scores.append((hit/n-base/ref_n,hit,base,key))
        if scores:
            _,hit,base,(gap,name)=max(scores)
            pos="in the same packet" if not gap else f"{abs(gap)} packet{'s' if abs(gap)>1 else ''} {'before' if gap<0 else 'after'}"
            evidence[code]=(f"Among other {group[1]} variants of this length, {hit}/{n} sites have {name} {pos}. "
                            f"Other leads of that length show this at {base}/{ref_n} sites. This is a search clue, not a test of causality.")
    return evidence


def packet_text(pkt):
    pc,raw,ops=pkt
    return "  |  ".join(t if k in KNOWN else f"[{cells(op)}]" for (k,t),op in ops)


def predicate_check(spans):
    """Test each gap independently, including the immediately adjacent controls."""
    total=0
    groups=Counter()
    for org,packets in spans:
        for j,(pc,raw,entries) in enumerate(packets):
            for (kind,t),op in entries:
                if kind!="unresolved" or not 0x6000<=op[0]<0x7000:
                    continue
                total+=1
                for d in (2,3,4):
                    if j+d>=len(packets):
                        continue
                    for (k,s),_ in packets[j+d][2]:
                        match=re.search(r"\?pr([0-3])\b",s)
                        if k in KNOWN and s.startswith("SQ.br") and match:
                            groups[d,(op[0]>>11)&1,int(match[1])]+=1
    require(total==56 and groups==Counter({(3,0,0):27,(3,1,1):16,(2,0,1):1,(4,0,3):1}),
            "Compact predicate evidence changed")
    return {"sites":total,"gap3_pr0":27,"gap3_pr1":16,"gap2_misses":1,"gap4_misses":1}


def forms_for_packet(packet, entries):
    # Fits refer to the packet. A repeated body does not prove slot ownership.
    result=defaultdict(list)
    for code,full,name,role in contextual(packet):
        result[code].append((full,name,role))
    for (cat,_),tail in entries:
        if cat!="unresolved" or len(tail)!=1 or tail[0]>>8!=0x3e:
            continue
        for _,body in entries:
            if len(body)!=2:
                continue
            match=public_store_extension(cells(body),cells(tail))
            raw=[body[0]|0x4000,body[1]]
            words=packet.split()
            base=1 if packet.startswith("3D") else 0
            end=base+2*(int(words[0],16)&7) if base else len(words)-1
            if match and any(words[j:j+2]==cells(raw).split() for j in range(base,end-1,2)):
                result[cells(tail)].append((cells(raw+tail),match[0],"possible store tail"))
    return result


def build(image, source, dest):
    data=image.read_bytes()
    require(sha(data)==N3,"Use the N3 01.00.0900 plaintext matching the analysis.")
    require(dest.resolve()!=source.resolve(),"Use a separate output directory.")
    public_tables(source)
    g3=g3_patterns(source)
    spans=[]
    npackets,counts,_=survey(data,"bllk-joined",on_section=lambda pc,words,p:spans.append((pc,p)))
    require([org for org,_ in spans]==[0,0x73340000] and npackets==29034,"PMEM map changed")
    public_hits=audit(source/"review.csv")
    groups=defaultdict(list)
    pages=[]
    # Store each lexical neighbor only once in the offline document.
    explicit={op for (k,_,op) in counts if k in KNOWN}
    census=Counter()
    neighbors=defaultdict(Counter)
    total=Counter()
    examples=defaultdict(Counter)
    companions=defaultdict(Counter)
    fits=defaultdict(Counter)
    anchors=Counter()
    for org,packets in spans:
        names=[{short(t) for (k,t),op in es if k in KNOWN and t!="nop"} for pc,raw,es in packets]
        desc=[packet_text(p) for p in packets]
        labels=[{t.lower() for (k,t),op in es if k in KNOWN} for pc,raw,es in packets]
        offset=len(pages)
        for j,(pc,raw,es) in enumerate(packets):
            body=raw[5:] if raw.startswith("3D") else raw
            sites=[(num,k,cells(op)) for num,((k,t),op) in enumerate(es,1) if k not in KNOWN]
            if body.startswith("F8") and not any(op[0]>>8==0xf8 for _,op in es):
                sites.append((0,"unassigned_prefix",body[:9]))
            pages.append([pcstr(pc),raw if sites else "",desc[j],int(org!=0)])
            if not sites:
                continue
            window=range(max(0,j-2),min(len(packets),j+3))
            ring=range(max(0,j-3),min(len(packets),j+4))
            local=set().union(*(names[i] for i in window))
            vector=any(x.startswith(("VB.","VA.","LS0.v","LS1.v")) for x in local)
            loop=any("lci0" in x for i in ring for x in labels[i])
            refs=forms_for_packet(raw,es)
            for num,k,code in sites:
                require(k in SCOPE,"unhandled slot type")
                key=(k,code)
                total[k]+=1
                neighbors[key].update(sorted(local))
                for i in window:
                    for name in sorted(names[i]):
                        examples[key][(i-j,name)]+=1
                    if not local:
                        siblings={cells(other) for ix,((kind,txt),other) in enumerate(packets[i][2],1)
                                  if kind not in KNOWN and (i!=j or ix!=num)}
                        for other in sorted(siblings):
                            companions[key][(i-j,other)]+=1
                if vector:
                    census[key,"vector"]+=1
                if loop:
                    census[key,"loop"]+=1
                if code==raw:
                    census[key,"alone"]+=1
                proposals=[]
                for full,name,role in refs[code]:
                    same=full in explicit
                    fits[key][(full,name,role,same)]+=1
                    if same:
                        anchors[key]+=1
                    detail="also explicit" if same else "no exact standalone anchor"
                    proposals.append(f"{full}  →  {name} ({role.replace('_',' ')}, {detail})")
                groups[key].append([offset+j,num," / ".join(proposals)])
    require(total==Counter(unresolved=26462,hypothesis=180,placeholder=126,unassigned_prefix=113),
            "Lost or duplicated slots")
    require(Counter(k for k,c in groups)==Counter(unresolved=13365,hypothesis=1,placeholder=20,unassigned_prefix=58),
            "Unexpected distinct totals")
    require(all(len(groups[k,c])==hits for (k,_,c),hits in counts.items() if k not in KNOWN),
            "Counts disagree with scanner")
    index={code for k,code in groups if k=="unresolved"}
    with (source/"review.csv").open(encoding="utf-8-sig") as f:
        baseline={r["encoding"]:int(r["hits"]) for r in csv.DictReader(f) if r["decoder"]=="unresolved"}
    require(baseline=={code:len(groups["unresolved",code]) for code in index},"wrong survey database")
    external=cross_profile(source,{c for k,c in groups if k in ("unresolved","hypothesis")})
    items=[]
    relatives=related_context(groups,examples)
    for (kind,code),sites in groups.items():
        key=kind,code
        stats={z:census[key,z] for z in ("alone","vector","loop")}
        lookup=public_match(code, source) if kind=="unresolved" else None
        tag,family,claim,conf,why=infer(kind,code,sites,fits[key],neighbors[key],stats,lookup)
        require(conf in LEVELS and all((claim,why,family)),"invalid lead "+code)
        main=sum(not pages[s[0]][3] for s in sites)
        n=len(sites)
        pcs=len({s[0] for s in sites})
        adjacent=examples[key].most_common(3)
        bursts=[]
        for (dist,name),freq in adjacent:
            where="same packet" if not dist else f"{abs(dist)} {'before' if dist<0 else 'after'}"
            bursts.append(f"{name} {where} ({freq}/{n})")
        evidence=" · ".join(bursts) if bursts else "No non-NOP instruction recognized within two packets."
        if not bursts and companions[key]:
            nearby=[]
            for (gap,other),hits in companions[key].most_common(3):
                position="same packet" if gap==0 else f"{abs(gap)} {'before' if gap<0 else 'after'}"
                nearby.append(f"{other} {position} ({hits}/{n})")
            evidence+=" Other unresolved cells include "+" · ".join(nearby)+"."
        if kind=="unresolved" and code in relatives:
            evidence+="  |  "+relatives[code]
        if fits[key]:
            evidence+=f"  |  {sum(bool(s[2]) for s in sites)}/{n} sites have packet fits. {anchors[key]} fits recur as explicit slots."
        ranks=", ".join(map(str,sorted(g3.get(code,[]))))
        cross=external.get(code,"")
        first=pages[sites[0][0]][0]
        last=pages[sites[-1][0]][0]
        candidates=" / ".join(f"{name} [{full}] ×{hits}" for (full,name,role,same),hits in fits[key].most_common())
        row=[code,SCOPE[kind],tag,family,conf,n,pcs,main,n-main,stats["alone"],stats["vector"],stats["loop"],
             first,last,claim,why,evidence,candidates,ranks,cross]
        require(len(row)==len(CSV_COLUMNS),"schema mismatch")
        items.append(row+[sites])
    items.sort(key=lambda row:(-row[5],row[0]))
    meta=dict(sha256=N3,packets=npackets,slots=sum(counts.values()),known=sum(n for (k,_,_),n in counts.items() if k in KNOWN),
              overview={k:dict(forms=sum(scope==k for scope,c in groups),sites=v) for k,v in total.items()},
              levels=dict(Counter(row[4] for row in items if row[1]==SCOPE["unresolved"])),
              status=dict(Counter(row[2] for row in items if row[1]==SCOPE["unresolved"])),
              public=public_hits,forms=len(items),sites=sum(total.values()),X1622=len(external),
              G3=sum(bool(row[18]) for row in items),vector_load_sites=sum(1 for row in items for s in row[-1] if ".vlddw" in s[2]))
    require(meta["slots"]==meta["known"]+total["unresolved"]+total["hypothesis"]+total["placeholder"],"coverage")
    meta["predicate_check"]=predicate_check(spans)
    meta["matched_variants"]=sum(bool(row[17]) for row in items)
    meta["related_context"]=len(relatives)
    write_reports(dest,meta,pages,items)
    return meta

def write_reports(dest,meta,pages,items):
    dest.mkdir(exist_ok=True,parents=True)
    with (dest/"encodings.csv").open("w",newline="",encoding="utf-8-sig") as f:
        out=csv.writer(f)
        out.writerow(CSV_COLUMNS)
        out.writerows(r[:-1] for r in items)
    with (dest/"occurrences.csv").open("w",newline="",encoding="utf-8-sig") as f:
        out=csv.writer(f)
        out.writerow(SITE_COLUMNS)
        for row in items:
            for pos,num,fit in row[-1]:
                pc,packet,_,loader=pages[pos]
                def label(d):
                    if not 0<=pos+d<len(pages) or pages[pos+d][3]!=loader:
                        return ""
                    s=pages[pos+d]
                    return s[0]+" "+s[2]
                out.writerow([pc,"loader" if loader else "main",num or "prefix",row[0],row[1],packet,
                              *map(label,range(-3,4)),fit])
    (dest/"summary.json").write_text(json.dumps(meta,indent=2)+"\n",encoding="utf8")
    atlas={"meta":meta,"columns":CSV_COLUMNS,"items":items,"pages":pages}
    encoded=json.dumps(atlas,ensure_ascii=False,separators=(",",":")).replace("<","\\u003c")
    template=(HERE/"atlas_template.html").read_text(encoding="utf8")
    require(template.count("__INVENTORY__")==1,"missing data marker")
    (dest/"index.html").write_text(template.replace("__INVENTORY__",encoded),encoding="utf8")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image",type=Path)
    parser.add_argument("stock_scan",type=Path)
    parser.add_argument("output",type=Path)
    parser.add_argument("--fetch-tables",action="store_true",help="Download missing pinned public references only")
    args=parser.parse_args()
    if args.fetch_tables:
        public_tables(args.stock_scan,True)
    print(json.dumps(build(args.image,args.stock_scan,args.output),indent=2))
