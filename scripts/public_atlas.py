# SPDX-License-Identifier: AGPL-3.0-or-later
"""Publish analytical results only. Original packets and nearby instructions stay local."""
import argparse
import csv
from collections import defaultdict
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "findings" / "n3"
TARGET = ROOT / "docs" / "atlas.html"
COLUMNS = ("encoding scope status family confidence sites packets main_sites loader_sites "
           "standalone near_vector near_loop first_pc last_pc hypothesis rationale "
           "local_evidence candidate_forms G3_ranks X1622_hint").split()
SITE = "encoding scope pc section slot proposed_reconstruction".split()
ADDRESS = r"0x[0-9A-F]{8}"
SCOPES = {"Unknown slots", "Loop hypothesis", "Orphan prefixes", "Unnamed fields"}


def read(path):
    with path.open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def publish(source):
    """Explicit field selection. Never copy input files or serialized packet lists."""
    DATA.mkdir(exist_ok=True, parents=True)
    for name, fields in (("encodings", COLUMNS), ("occurrences", SITE)):
        rows = read(source / (name + ".csv"))
        with (DATA / (name + ".csv")).open("w", encoding="utf-8", newline="") as f:
            out = csv.writer(f, lineterminator="\n")
            out.writerow(fields)
            for r in rows:
                out.writerow([r[k] for k in fields])
    summary = json.loads((source / "summary.json").read_text(encoding="utf-8"))
    for k, v in summary.items():
        if k == "sha256" and re.fullmatch("[0-9a-f]{64}", v):
            continue
        def counts(value):
            return type(value) is int or isinstance(value, dict) and all(counts(n) for n in value.values())
        if not counts(v):
            raise ValueError("unexpected summary field")
    (DATA / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8", newline="\n")


def inventory():
    meta = json.loads((DATA / "summary.json").read_text(encoding="utf-8"))
    rows = read(DATA / "encodings.csv")
    sites = read(DATA / "occurrences.csv")
    assert len(rows) == meta["forms"] == 13444 and len(sites) == meta["sites"] == 26881
    locs, pages, ids = defaultdict(list), [], {}
    for r in sites:
        assert list(r) == SITE and re.fullmatch(ADDRESS, r["pc"])
        assert r["section"] in ("main", "loader")
        page = (r["pc"], int(r["section"] == "loader"))
        if page not in ids:
            ids[page] = len(pages)
            pages.append(page)
        slot = 0 if r["slot"] == "prefix" else int(r["slot"])
        locs[r["scope"], r["encoding"]].append((ids[page], slot, r["proposed_reconstruction"]))
    items = []
    for entry in rows:
        assert list(entry) == COLUMNS and entry["scope"] in SCOPES
        assert re.fullmatch("[0-9A-F]{4}( [0-9A-F]{4}){0,3}", entry["encoding"])
        assert entry["confidence"] in ("high", "medium", "low", "unknown")
        row = [entry[k] for k in COLUMNS]
        row[5:12] = map(int, row[5:12])
        group = locs.pop((row[1], row[0]))
        assert len(group) == row[5] and row[7] + row[8] == row[5]
        items.append(row + [group])
    assert not locs
    return dict(meta=meta, columns=COLUMNS, items=items, pages=pages)


def render():
    # Both views share controls. Public pages are just (address, loader flag).
    s = (ROOT / "research" / "atlas_template.html").read_text(encoding="utf-8")
    start = s.index(""" html+='<div class="context">';""")
    end = s.index(" if(fit)html", start)
    s = s[:start] + s[end:]
    s = (s.replace("pages[x[0]][3]", "pages[x[0]][1]")
         .replace("[pc,raw,decoded,section]", "[pc,section]")
         .replace("Packet context · ", "Occurrence · ")
         .replace("Original packet cells remain visible.", "Each location links a normalized pattern to a byte address.")
         .replace("This private report includes packet excerpts and should stay local.", "This public edition omits raw packets and disassembly windows.")
         .replace("The context shows three packets on each side without crossing code sections.", "Context statistics stay within code sections.")
         .replace("Bracketed cells lack a complete decode.", "This public edition contains analytical results only.")
         .replace("CEVA instruction atlas</h1>", "CEVA instruction atlas · Public</h1>"))
    assert "raw_packet" not in s and "esc(raw)" not in s and "pages[j];" not in s
    data = json.dumps(inventory(), ensure_ascii=False, separators=(",", ":")).replace("<", "\\u003c")
    return s.replace("__INVENTORY__", data)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source", type=Path, help="optional local atlas directory to extract fresh analytical results")
    p.add_argument("--check", action="store_true")
    args = p.parse_args()
    if args.source:
        publish(args.source)
    html = render()
    if args.check:
        if html != TARGET.read_text(encoding="utf-8"):
            raise SystemExit("stale public atlas")
    else:
        TARGET.write_text(html, encoding="utf-8", newline="\n")
    print("Checked 13,444 forms and 26,881 site annotations")
