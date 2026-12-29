# SPDX-License-Identifier: AGPL-3.0-or-later
"""Offline CEVA evidence index and capture regressions. Python 3.10+."""
import argparse
from collections import Counter
import csv
import json
from pathlib import Path
import re
import sqlite3
import struct
import sys
from common import (ROOT, PIN, SDK, sha, require, arith, cevax)
from scan import survey, classify
import arithmetic
import goals
import sweep
import infer
import analyze
from sources import isa_tables

SCHEMA = """
CREATE TABLE IF NOT EXISTS reference(
 source TEXT, row_no INTEGER, label TEXT, details TEXT, source_sha TEXT,
 PRIMARY KEY(source,row_no));
CREATE TABLE IF NOT EXISTS images(
 id TEXT PRIMARY KEY, sha256 TEXT, format TEXT, base INTEGER, packets INTEGER);
CREATE TABLE IF NOT EXISTS files(
 name TEXT, image TEXT REFERENCES images(id), PRIMARY KEY(name,image));
CREATE TABLE IF NOT EXISTS observations(
 image TEXT REFERENCES images(id), decoder TEXT, mnemonic TEXT, encoding TEXT,
 occurrences INTEGER, example_pc INTEGER, packet TEXT, example_text TEXT,
 PRIMARY KEY(image,decoder,mnemonic,encoding));
CREATE TABLE IF NOT EXISTS annotations(
 image TEXT REFERENCES images(id), pc INTEGER, kind TEXT, encoding TEXT,
 description TEXT, nearby TEXT, packet TEXT);
CREATE INDEX IF NOT EXISTS note_image ON annotations(image);
CREATE TABLE IF NOT EXISTS arithmetic(
 case_id INTEGER PRIMARY KEY, mnemonic TEXT, encoding TEXT, parameters TEXT,
 expected TEXT, tool_revision TEXT);
CREATE TABLE IF NOT EXISTS captures(
 generation TEXT PRIMARY KEY, log_sha TEXT UNIQUE, sample_sha TEXT UNIQUE,
 fixture_sha TEXT, result TEXT, rows_json TEXT);
CREATE TABLE IF NOT EXISTS regressions(
 generation TEXT REFERENCES captures(generation), probe TEXT, observed TEXT,
 prediction TEXT, matches INTEGER, PRIMARY KEY(generation,probe));
CREATE TABLE IF NOT EXISTS operand_sweep(family TEXT,status TEXT,cases INTEGER,example TEXT,
 encoding TEXT,other TEXT,PRIMARY KEY(family,status));
CREATE TABLE IF NOT EXISTS support(instruction TEXT,encoding TEXT PRIMARY KEY,simulator TEXT);
CREATE TABLE IF NOT EXISTS contracts(name TEXT PRIMARY KEY,vectors INTEGER,alternative_errors INTEGER,
 first_example TEXT, expected_sha TEXT);
CREATE TABLE IF NOT EXISTS profile(mhz INTEGER,stage TEXT,packets INTEGER,nops INTEGER,operations TEXT,
 PRIMARY KEY(mhz,stage));
CREATE TABLE IF NOT EXISTS inference(example TEXT PRIMARY KEY,hypotheses TEXT);
CREATE VIEW IF NOT EXISTS review AS
 SELECT decoder,encoding,sum(occurrences) hits,count(*) images,
 min(example_text) example FROM observations WHERE decoder!='openofdm'
 GROUP BY decoder,encoding;
"""
def connect(path):
    db=sqlite3.connect(path)
    db.execute("PRAGMA foreign_keys=ON")
    db.executescript(SCHEMA)
    return db

def catalog(db,tables=None):
    db.execute("delete from reference")
    paths=isa_tables(tables) if tables is not None else ()
    for path in sorted(paths):
        digest=sha(path.read_bytes())
        with path.open(encoding="utf-8-sig",newline="") as f:
            for index,row in enumerate(csv.DictReader(f),2):
                label=row.get("pattern") or next(iter(row.values()))
                if "cells_execution_order" in row:
                    op=[int(v,16) for v in row["cells_execution_order"].split()]
                    row["decoder"],row["decoded"]=classify(op,0)
                    row["community_encoder_match"]=list(cevax.encode(label))==op
                db.execute("insert into reference values(?,?,?,?,?)",
                           (path.name,index,label,json.dumps(row),digest))
    for table,rows,cols in (("operand_sweep",sweep.sweep(),6), ("support",arithmetic.gaps(),3), ("contracts",goals.contracts(),5),
                            ("profile",goals.profile(),5)):
        db.execute("delete from "+table)
        db.executemany(f"insert into {table} values({','.join('?'*cols)})",rows)
    db.execute("delete from inference")
    for r in infer.real():
        db.execute("insert into inference values(?,?)",(r["example"],json.dumps(r)))
    for mode,fits in infer.scale().items():
        db.execute("insert into inference values(?,?)",(f"vps0={mode}",json.dumps(fits)))
    db.execute("delete from arithmetic")
    for i,(name,op,opts,expected) in enumerate(arithmetic.check(),1):
        db.execute("insert into arithmetic values(?,?,?,?,?,?)",
                   (i,name,op,json.dumps(opts),json.dumps(expected),PIN))

def index(db,path,fmt="container",base=0,*,raw=None):
    if raw is None:
        raw=path.read_bytes()
    if fmt=="bllk":
        fmt="container"
    digest=sha(raw)
    key=f"{digest}/{fmt}/{base}"
    notes=[]
    count,ops,examples=survey(raw,fmt,base,notes=notes)
    db.execute("insert or ignore into images values(?,?,?,?,?)",(key,digest,fmt,base,count))
    db.execute("update images set packets=? where id=?",(count,key))
    db.execute("delete from observations where image=?",(key,))
    db.execute("delete from annotations where image=?",(key,))
    db.executemany("insert into annotations values(?,?,?,?,?,?,?)",((key,*r) for r in notes))
    db.executemany("insert into observations values(?,?,?,?,?,?,?,?)",
                   [(key,*k,v,*examples[k]) for k,v in ops.items()])
    name=str(path.relative_to(ROOT).as_posix()) if path.is_relative_to(ROOT) else path.name
    db.execute("insert or ignore into files values(?,?)",(name,key))
    totals=Counter()
    for (kind,_,_),n in ops.items(): totals[kind]+=n
    print(name, count, "packets",dict(totals))

def examples(db):
    # Match the community SDK's test_sdk.py layout selection and base.
    paths=sorted((SDK/"examples").rglob("*.s"))
    require(paths,"missing community examples")
    for path in paths:
        src=path.read_text(encoding="utf8")
        layout="pack" if "// layout: pack" in src else "line"
        prog=cevax.assemble(src,layout,base=0x1000)
        words=cevax.image(prog)
        index(db,path,"pmem",0x1000,raw=struct.pack(f"<{len(words)}H",*words))

def fixture():
    spec=[arith.PAIRS,arith.MODES,arith.expected(),sha(analyze.prediction_json().encode())]
    return sha(json.dumps(spec).encode())

def ingest(db,text):
    # Validate the complete, isolated service session before retaining any rows.
    result=analyze.analyze(text,{r[0] for r in db.execute("select generation from captures")})
    gen=result["generation"]
    rows=[[int(w,16) for w in row.split()] for row in
          re.findall(r"isa1 gen=[0-9a-f]{8} row=\d+((?: [0-9a-f]{8}){16})",text)]
    require(len(rows)==16,"bad capture shape")
    # Repeated arithmetic results across different generations are expected.
    db.execute("insert into captures values(?,?,?,?,?,?)",
               (gen,sha(text.encode()),sha(json.dumps([gen,rows]).encode()),fixture(),
                json.dumps(result),json.dumps(rows)))
    names=[f"vps0={m}" for m in arith.MODES[:-1]]+["vps0=1 repeat","VA3","VB3","VA4","VB4"]
    for name,actual,ref in zip(names,rows[1:-1],arith.expected(),strict=True):
        db.execute("insert into regressions values(?,?,?,?,?)",
                   (gen,name,json.dumps(actual),json.dumps(ref),int(actual==ref)))
    return result

def replay(db):
    # Run fixed simulator cases, never code supplied in a log or image.
    checks=arithmetic.check()
    predicted=arithmetic.replay_probe()
    require(list(sweep.sweep())==list(db.execute("select * from operand_sweep order by family,status")),
            "assembler coverage changed, review before refreshing")
    require(sorted(goals.contracts())==list(db.execute("select * from contracts order by name")),
            "numerical contracts changed")
    require(sorted(arithmetic.gaps())==list(db.execute("select * from support order by instruction")),
            "simulator support changed, recheck semantics")
    stored=list(db.execute("select mnemonic,encoding,parameters,expected from arithmetic order by case_id"))
    require(stored==[(n,op,json.dumps(o),json.dumps(e)) for n,op,o,e in checks],
            "simulator case drift or empty database: review before refreshing")
    differences=0
    for gen,fingerprint,raw in db.execute("select generation,fixture_sha,rows_json from captures"):
        require(fingerprint==fixture(),f"{gen}: fixture changed, use original version")
        rows=json.loads(raw)[1:-1]
        for i,(a,b) in enumerate(zip(rows,predicted,strict=True)):
            lanes=[j for j,(x,y) in enumerate(zip(a,b,strict=True)) if x!=y]
            if lanes:
                differences+=1
                print(gen,"row",i+1,"mismatch lanes",lanes)
    print(len(checks),"simulator cases passed,",summary(db)["captures"],"sessions,",differences,"captured rows differ")
    return int(bool(differences))

def summary(db):
    tables=["support","inference","contracts","reference","files","images","arithmetic","captures","regressions"]
    out={k:db.execute("select count(*) from "+k).fetchone()[0] for k in tables}
    out["operand_cases"]=dict(db.execute("select status,sum(cases) from operand_sweep group by status"))
    out["static_packets"]=db.execute("select coalesce(sum(packets),0) from images").fetchone()[0]
    out["static_slots"]=dict(db.execute("select decoder,sum(occurrences) from observations group by decoder"))
    out["annotations"]=dict(db.execute("select kind,count(*) from annotations group by kind"))
    out["capture_differences"]=db.execute("select count(*) from regressions where matches=0").fetchone()[0]
    return out

def report(db):
    print(json.dumps(summary(db),indent=2))
    for row in db.execute("select * from review order by images desc,hits desc,encoding limit 20"):
        print(*row)

def export(db,dest):
    """Regenerate derived tables only. Raw logs are never exported."""
    dest.mkdir(exist_ok=True,parents=True)
    for table,query in {
        "leads":"""select kind,encoding,count(distinct images.sha256) contents,count(*) hits,
            sum(nearby like '%VA.%' or nearby like '%VB.%') near_vector,
            min(description) example from annotations join images on image=id
            where kind in ('placeholder','unresolved','hypothesis')
            group by kind,encoding order by near_vector desc,contents desc,hits desc,encoding""",
        "contexts":"""select image,printf('0x%08X',pc) pc,kind,encoding,description,nearby,packet
            from annotations where kind!='header' order by image,pc,encoding""",
        "headers":"""select image,encoding,count(*) hits from annotations where kind='header'
            group by image,encoding order by image,encoding""",
        "extensions":"""select image,printf('0x%08X',pc) pc,kind,encoding reconstructed,
            description,packet from annotations where kind in ('extension_fit','packed_fit',
            'packed_pair','packed_prefix_ambiguous','packed_adjacent') order by image,pc,encoding""",
        "coverage":"""select mnemonic,count(distinct encoding) encodings,
            sum(occurrences) static_slots,count(distinct image) images
            from observations group by mnemonic order by static_slots desc,mnemonic""",
        "review":"""select decoder,encoding,sum(occurrences) hits,count(distinct image) images,
            min(example_text) example from observations where decoder!='openofdm'
            group by decoder,encoding order by images desc,hits desc,encoding""",
        "profile":"select * from profile order by mhz,packets desc",
        "operand_sweep":"select * from operand_sweep order by family,status",
        "support":"select * from support order by instruction",
        "contracts":"select * from contracts order by name",
        "regressions":"select generation,probe,matches from regressions order by generation,probe",
        "images":"select name,sha256,format,base,packets from files join images on id=image order by name,id"
    }.items():
        rows=db.execute(query)
        with (dest/(table+".csv")).open("w",encoding="utf8",newline="") as f:
            w=csv.writer(f)
            w.writerow([d[0] for d in rows.description])
            for row in rows:
                w.writerow(["'"+x if isinstance(x,str) and x.startswith(("=","+","-","@")) else x for x in row])
    (dest/"summary.json").write_text(json.dumps(summary(db),indent=2)+"\n",encoding="utf8")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--db",type=Path,required=True, help="Private SQLite database outside this repository")
    sub=p.add_subparsers(dest="cmd",required=True)
    for cmd in ("report","replay","examples"): sub.add_parser(cmd)
    build=sub.add_parser("build",help="Run the synthetic numerical and encoding checks")
    build.add_argument("--tables",type=Path,help="Optional pinned OpenDJI reference tables")
    build.add_argument("--images",type=Path,help="Optional local tree of OpenOFDM dsp_rpc images")
    sub.add_parser("export").add_argument("directory",type=Path)
    scan=sub.add_parser("scan")
    scan.add_argument("image",type=Path)
    scan.add_argument("--format",choices=["container","bllk","bllk-joined","pmem","cells"],default="container")
    scan.add_argument("--base",type=lambda s:int(s,0),default=0)
    sub.add_parser("capture").add_argument("log",type=Path)
    sub.add_parser("find").add_argument("term")
    args=p.parse_args()
    with connect(args.db) as db:
        if args.cmd=="build":
            catalog(db,args.tables)
            if args.images is not None:
                paths=sorted(args.images.rglob("dsp_rpc*.bin"))
                require(paths,"missing OpenOFDM fixtures")
                for path in paths: index(db,path)
        elif args.cmd=="examples": examples(db)
        elif args.cmd=="export": export(db,args.directory)
        elif args.cmd=="scan": index(db,args.image.resolve(),args.format,args.base)
        elif args.cmd=="find":
            term="%"+args.term+"%"
            for source,label,d in db.execute("select source,label,details from reference where details like ? order by source,row_no",(term,)):
                print(source,label,d)
            for row in db.execute("select * from support where instruction like ? or encoding like ?",(term,term)):
                print(*row)
            for row in db.execute("select * from inference where example like ?",(term,)):
                print(*row)
            for row in db.execute("select mnemonic,encoding,sum(occurrences) from observations where mnemonic like ? or encoding like ? group by mnemonic,encoding order by 3 desc limit 20",(term,term)):
                print(*row)
            return 0
        elif args.cmd=="capture":
            evidence=ingest(db,args.log.read_text(encoding="utf-8-sig",errors="strict"))
            print(json.dumps(evidence,indent=2))
            return int(not evidence["all_match"])
        elif args.cmd=="replay": return replay(db)
        report(db)
    return 0

if __name__=="__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(f"Rejected: {exc}",file=sys.stderr)
        sys.exit(2)
