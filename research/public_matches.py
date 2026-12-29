# SPDX-License-Identifier: AGPL-3.0-or-later
"""Static crosswalk for complete, normalized CEVA slots from scan.survey.

Run python -B public_matches.py PATH_TO_PRIVATE_REVIEW_CSV for counts only.
Place the two pinned layout tables beside the input or use --tables.
Inputs are compared as integer tuples. No image is run and no network access
or external code download is required. Headers, stripped fields, prefixes
and potential sibling tails are never guessed here.

The pinned OpenDJI tables cover 85 literal forms and 79 layouts. E420Z
moved six CPM literals to four general layouts, with 79 remaining literals
and 83 layouts. These sources are related, so agreements are not independent.

https://github.com/LAP87/OpenDJI/tree/6016ce701bf4f62ebef1c84f0d319228b0af5495/findings/dsp/data
https://github.com/E420Z/Dji-N3-G3-ceva-x-dsp-sdk-asm-dsm/tree/71dff17e6c311241040215ccd0bdf63d49acd55c/cevax
https://github.com/OpenOFDM/openofdm/blob/d744b938a81837fa7e9e687c7a36a53bb887ac36/fw/dsp/ceva_asm.py

The last file has Git blob 45011cc277cec1eeb78029d7e84f6ecdee0191ea,
identical to the local release 0.2.3 assembler. The same assembler is
present in the inspected dev and n3 branches. The jesuslg123 fork at
541a9e6 carries the same tables. The earlynerd fork at c300423 still uses
the six CPM literals. This is a snapshot of publicly available coverage.
"""
import argparse
import csv
from functools import lru_cache
from itertools import product
import json
from pathlib import Path
import re

from common import ca, cells as format_cells, require
from sources import crosswalk_tables
from cevax import codec


def _table(folder, name):
    with (folder / f"ceva-x-{name}.csv").open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


@lru_cache(maxsize=1)
def _fixed(folder):
    if folder is None:
        return {op: text for text, op in codec.FIXED.items()}
    out = {}
    for row in _table(folder, "fixed-encodings"):
        op = tuple(int(v, 16) for v in row["cells_execution_order"].split())
        text = row["instruction"]
        require(op == tuple(codec.encode(text)), "OpenDJI / E420Z literal disagreement")
        out[op] = text
    for text, op in codec.FIXED.items():
        require(op in out and codec.norm(out[op]) == codec.norm(text), "changed E420Z literal")
    return out


def _match_form(op):
    # Try every same-size variant. The default encoder can prefer a shorter
    # alternative. A successful decode alone is insufficient for that case.
    for f in codec._FORMS:
        for v in f.variants:
            if v["n"] != len(op) or any((x&m) != k for x,m,k in zip(op,v["mask"],v["fixed"])):
                continue
            text = f.decode(v, op)
            match = text and f.rx.fullmatch(text)
            values = f.values(match) if match else None
            if values is not None and f.fits(v, values) and tuple(f.build(v, values)) == op:
                return text, "E420Z 71dff17", f"Exact {f.name} variant re-encoding"


def _vectors():
    """Finite register and mode sweeps. Omit arbitrary strides and transposes."""
    vr, vi, vo, vc = range(16), range(12), range(12,16), range(4)
    for fn in (ca.enc_vb_vaddsub16, ca.enc_vb_vswasw):
        for args in product(vr, repeat=4):
            yield fn(*args)
    for op in ca.VB_ALU_SPECS:
        for args in product(vr, repeat=3):
            yield ca.enc_vb_alu(op, *args)
    for args in product(vi,vi,vi,(True,False)):
        yield ca.enc_va_vmpyxp(*args)
    for fn, domains in (
        (ca.enc_va_vsqax,(vi,vi)), (ca.enc_va_vsqacx,(vi,vo)),
        (ca.enc_vb_vclr,(vo,)), (ca.enc_vb_vaddint,(vi,)),
        (ca.enc_vb_vshift,(vr,vc,vr,(True,False))),
        (ca.enc_vb_vshiftw,(vr,vc,vr,(True,False))),
        (ca.enc_vb_vfill,(vc,vr)), (ca.enc_vb_vmovi,(range(-32,32),vc)),
        (ca.enc_vb_vmova_vu,(range(2),)), (ca.enc_vlbf,(range(256),ca.VLBF_FIELDS)),
    ):
        for args in product(*domains):
            yield fn(*args)
    yield ca.enc_va_vmpy_vi1_vi2_vi4(0,False)
    yield ca.enc_va_vmpy_vi1_vi2_vi4(2,True)
    yield ca.enc_vb_vmova_a0_vc0()
    modes = ("none","inc","s0","s1","s2","s3")
    for p, v, mode, unit, vu in product(range(8),vr,modes,range(2),(None,0,1)):
        if vu is not None or (v < 12 and (unit == 0 or mode != "inc")) or (unit == 0 and mode == "s0"):
            yield ca.enc_vlddw(p,v,mode=mode,unit=unit,vu=vu)
    for v,p,mode in product(vr,range(8),("none","s0","s1","s2","s3")):
        yield ca.enc_vstdw(v,p,mode=mode)
    for p in range(8):
        yield ca.enc_vstdw(0,p,mode="s0",concat=True)


@lru_cache(maxsize=1)
def _openofdm():
    return {tuple(words) for words in _vectors()}


@lru_cache(maxsize=1)
def _stores():
    # Build names from encoder arguments. The pinned decoder sometimes
    # consumes only two cells of a three-cell store with +s1, +s2 or +s3.
    result = {}
    for v,p,mode in product(range(16),range(8),("none","s0","s1","s2","s3")):
        tail = "" if mode == "none" else f"+{mode}"
        op = tuple(ca.enc_vstdw(v,p,mode=mode))
        result[op] = f"LS0.vstdw{{8dw}} {ca.format_vreg(v)}, (r{p}){tail}"
    for p in range(8):
        op = tuple(ca.enc_vstdw(0,p,mode="s0",concat=True))
        result[op] = f"LS0.vstdw{{8dw,concat}} vi0[0], (r{p})+s0"
    require(len(result) == 648, "ambiguous store encodings")
    return result


def _wide_vector(op):
    # Derive arguments first for the forms with large domains. Only
    # the exact re-emitted tuple is eligible, including all reserved bits.
    if len(op) == 3 and op[0] & 0xdfc0 == 0xc740:
        a,b,c = op
        v = ((a>>3 & 3)<<2) | ((a&1)<<1) | (b>>15)
        imm = ((c&1023)<<2) | ((a>>1)&3)
        if imm >= 2048:
            imm -= 4096
        return v < 12 and tuple(ca.enc_vlddw(b>>3&7,v,unit=a>>13&1,imm=16*imm)) == op
    if len(op) == 4 and op[2] == 0xbfed:
        a,b,_,d = op
        col = ((d>>2)&4) | (d&3)
        args = (d>>5&15,b&7,b>>4&7,b>>11&7,col,d>>9&15,((a&3)<<2)|(b>>14),d>>2&1)
        return not col%2 and tuple(ca.enc_vb_vtransdw(*args)) == op
    return False


def public_match(cells: str, folder=None):
    """Return (text, source, evidence) for an exact slot, otherwise None."""
    if not re.fullmatch(r"[0-9A-F]{4}(?: [0-9A-F]{4}){0,3}", cells):
        return None
    op = tuple(int(v, 16) for v in cells.split())
    if op in _fixed(folder):
        if folder is None:
            return _fixed(folder)[op], "E420Z 71dff17", "Exact fixed encoding"
        return _fixed(folder)[op], "OpenDJI 6016ce7", "Exact fixed encoding reassembled by E420Z"
    hit = _match_form(op)
    if hit:
        return hit
    if op in _stores():
        return _stores()[op], "OpenOFDM 4790ad2", "Exact store encoding including stride and register"
    if len(op) > 1 and (op in _openofdm() or _wide_vector(op)):
        text, n = ca.decode_one(list(op),0,0)
        text = text.strip().removeprefix("||").strip()
        if n == len(op) and not text.startswith("."):
            return text, "OpenOFDM 4790ad2", "Exact vector encoder output and full-length decode"
    return None


def public_store_extension(pair: str, tail: str):
    """Check a normalized store and an observed sibling in the same packet.

    The caller must establish that bit 14 was set on the original main pair.
    Keep both original slots. An exact reconstruction cannot assign the tail.
    """
    if not re.fullmatch(r"[8C]7C[01] [0-9A-F]{4}", pair) or not re.fullmatch(r"3E0[1-3]", tail):
        return None
    op = (int(pair[:4],16) | 0x4000, int(pair[5:],16), int(tail,16))
    if op in _stores():
        reason = f"{format_cells(op)} reassembles exactly. Extension ownership is uncertain."
        return _stores()[op], "OpenOFDM 4790ad2", reason
    return None


def audit(path: Path, folder=None):
    folder = path.parent if folder is None else folder
    crosswalk_tables(folder)
    def match(value):
        return public_match(value, folder)

    # Compare the complete typed layouts, including inversion and categories.
    layouts = {(form.name,k):(form,v) for form in codec._FORMS for k,v in enumerate(form.variants)}
    archived = _table(folder, "forms")
    for row in archived:
        f,v = layouts[row["form"],int(row["variant"])]
        fields = ";".join(name+":"+",".join(
            f"(bit{i},cell{j},bit{k}{' inv' if inv else ''})" for i,j,k,inv in bits)
            for name,bits in v["fields"].items())
        cats = ";".join(f"{name}:bits{bits}->{dict(sorted(tab.items()))}"
                        for name,(bits,tab) in v["cats"].items())
        require((f.pat,v["n"],format_cells(v["fixed"]),fields,cats,",".join(v["signed"]),str(v["same"]))
                == (row["pattern"],int(row["cells"]),row["fixed_hex"],row["fields"],
                    row["categories"],row["signed"],row["same"]), "layout mismatch")
    require(all(match(format_cells(op)) for op in _fixed(folder)), "missing fixed encoding")
    require(all(match(format_cells(op)) for op in _stores()), "missing store encoding")
    require(_wide_vector(tuple(ca.enc_vlddw(4,11,unit=1,imm=-208)))
            and _wide_vector(tuple(ca.enc_vb_vtransdw(0,1,2,3,6,12,14,1))), "bad wide operands")
    require("vi9[0]" in public_store_extension("87C1 4000","3E01")[0]
            and "+s3" in public_store_extension("87C1 4180","3E03")[0]
            and not public_store_extension("87C1 4004","3E01")
            and not public_store_extension("87C1 4000","3E04"), "store controls failed")
    require(match("FFF2 D123 38E4") and not match("BFF2 D123")
            and not match("8FEA 0100") and not match("3C81")
            and not match("EE04 4080 38E4 0000"), "exact-width controls failed")
    counts = {}
    with path.open(encoding="utf-8-sig", newline="") as stream:
        for r in csv.DictReader(stream):
            if r["decoder"] == "unresolved":
                counts[r["encoding"]] = counts.get(r["encoding"],0) + int(r["hits"])
    matches = {k:n for k,n in counts.items() if match(k)}
    short = sum(ca.decode_one(list(op),0,0)[1] != len(op) for op in _stores())
    return dict(opendji_fixed=len(_fixed(folder)), opendji_layouts=len(archived),
                e420z_fixed=len(codec.FIXED), e420z_layouts=len(layouts),
                openofdm_vector_encodings=len(_openofdm()),
                openofdm_store_decode_gaps=short,
                distinct=len(counts), occurrences=sum(counts.values()),
                matched_distinct=len(matches), matched_occurrences=sum(matches.values()))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Static table crosswalk. Print aggregate counts.")
    parser.add_argument("review_csv", type=Path)
    parser.add_argument("--tables", type=Path, help="Directory containing OpenDJI forms and literals")
    args = parser.parse_args()
    print(json.dumps(audit(args.review_csv, args.tables), indent=2))
