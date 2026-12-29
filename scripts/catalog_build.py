# SPDX-License-Identifier: AGPL-3.0-or-later
"""Regenerate the public, offline reference from three pinned source trees."""
from __future__ import annotations

import argparse
import ast
import csv
import hashlib
import inspect
import json
from pathlib import Path
import sys

from catalog_specs import ALIASES, DJ_ROWS, OPS, TEXT_SAMPLES

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

REVISIONS = {
    "OpenOFDM/openofdm": "4790ad2bd8a533cefb4eb6c18c078f6cf300b849",
    "E420Z/Dji-N3-G3-ceva-x-dsp-sdk-asm-dsm": "71dff17e6c311241040215ccd0bdf63d49acd55c",
    "LAP87/OpenDJI": "6016ce701bf4f62ebef1c84f0d319228b0af5495",
}
OF, EZ, DJ = [f"https://github.com/{name}/blob/{sha}/" for name, sha in REVISIONS.items()]
DJ += "findings/dsp/data/ceva-x-"
OF += "dsp/"
EZ += "cevax/"
DATA = ROOT / "ceva_toolkit/data/catalog.json"
DJ_FILES = {
    "forms": "4b863a6f57f6c4ba8415c77d74dce26148638516e0c36d7da44b975ad8fd95e2",
    "fixed-encodings": "935515bdceb9776eead7b679875cb20bb11516c34063734e6021074981768cd4",
    "instructions": "aa96c495dad3a3be05f3c0776f9706a29a62f7c297ff6b3f8d34c0c44d52b5ab",
    "latencies": "d6cf478bc48aef4b3d15f7eae20c423c6240bf351ed0dc55adb23ea4cab06df8",
}
# These are multi-instruction initializers and a packet header, excluded
# from mnemonic coverage. Each standalone encoder must have a call in OPS.
PSEUDO = {"enc_vb_mode_init", "enc_mod_init", "enc_vec_init", "enc_sp_init_dmem", "enc_vliw_hdr"}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def cells(words):
    return " ".join(f"{word:04X}" for word in words)


def opendji(path):
    data = {}
    for name, expected in DJ_FILES.items():
        file = path / "findings/dsp/data" / f"ceva-x-{name}.csv"
        check(digest(file) == expected, f"OpenDJI source changed for {name}")
        with file.open(encoding="utf-8", newline="") as source:
            data[name] = dict(enumerate(csv.DictReader(source), 2))
    check(set(data["instructions"]) == {n for v in DJ_ROWS.values() for n in v},
          "Unmapped instruction summary row")
    return data


def encoder(asm, expression):
    """Only calls from catalog_specs are used. Never eval a user expression."""
    node = ast.parse("enc_" + expression, mode="eval").body
    fn = getattr(asm, node.func.id)
    args = [ast.literal_eval(arg) for arg in node.args]
    kwargs = {kw.arg: ast.literal_eval(kw.value) for kw in node.keywords}
    return fn, fn(*args, **kwargs)


def probe(sim, name, words):
    """Observe the pinned one-slot model on zero data, never device state."""
    class Trace(sim.CevaSim):
        def _check_read(self, reg, pc, consumer):
            reads[reg] = consumer
            return super()._check_read(reg, pc, consumer)

    reads = {}
    cpu = Trace(words + [0x3CA0] * 12)
    cpu.stride0, cpu.vux = 12, 1
    cpu.preds["prs0"] = True
    try:
        end = cpu._exec_one(0, 0)
    except sim.SimError as exc:
        if "Unsupported instruction" not in str(exc):
            raise
        return {"model": "unsupported"}
    if name in ("LS0.push", "LS0.pop"):
        return {"model": "stub", "caveat": "Accepted as a no-op. Stack effects are absent."}
    if name == "SQ.callr" and not cpu._ret_stack:
        return {"model": "unsupported", "caveat": "The short call is interpreted as a branch. No return is saved."}
    if name not in ("SQ.br", "SQ.brr", "SQ.call", "SQ.callr") and end != len(words):
        return {"model": "unsupported", "caveat": f"Dispatch consumed {end} of {len(words)} cells."}
    return {"model": "accepted", "reads": reads, "writes": {k: w.kind for k, w in cpu._writes.items()}}


def example(name, call, words, asm, codec, sim):
    primary, n = asm.decode_one(words, 0, 0)
    public, m = codec.decode(words)
    primary = primary.strip()
    of_name = primary.lstrip("| ").split()[0].split("{")[0]
    match = of_name in [name, *ALIASES.get(name, ())]
    # For the extended form OpenOFDM prints the absolute name but includes the displacement.
    if name in ("SQ.brr", "SQ.callr") and of_name == name[:-1] and "disp=" in primary:
        match = True
    check((match and n == len(words)) or (name == "SQ.callr" and len(words) == 2),
          f"Unexpected OpenOFDM decode for {name}: {primary}")
    decoded = not public.startswith(".cells") and m == len(words)
    exact = False
    if decoded:
        try:
            exact = codec.encode(public) == words
        except codec.EncodeError:
            pass
    return {
        "cells": cells(words), "encoder": call,
        "openofdm": primary, "openofdm_match": match and n == len(words),
        "text": public if decoded else None, "text_roundtrip": exact,
        **probe(sim, name, words),
    }


def timing(sim, examples):
    # Project observed output classes onto useful reader classes. The
    # simulator's generic default for untracked state is never a measurement.
    producers = {p for e in examples for p in e.get("writes", {}).values()}
    rules = {}
    for p in sorted(producers):
        if p in ("sq_mov_lci0", "sq_modlci"):
            readers = ["sq_bkrep"]
        elif p in ("sc_cmpzs", "cmp_eq"):
            readers = ["predicate"]
        elif p == "post_inc":
            readers = ["generic", "sc_adds"]
        elif p in ("vb_vmovi", "vb_vmova_vc"):
            readers = ["vb"]
        elif p.startswith("vb_") or p in ("va", "vlddw"):
            readers = ["vb", "va", "vb_vswasw", "vstdw"]
        elif p.startswith("sc_") or p == "cpm_in":
            readers = ["generic", "sc_cmpzs", "sc_adds", "ls0_addr"]
        else:
            readers = ["generic", "sc_mov_ar", "ls0_st_val", "sq_lci0"]
        rules[p] = {r: sim.required_distance(p, r, strict=True) for r in readers}
    return rules


def names(examples, enc, dec):
    result = []
    if any(e[enc] for e in examples):
        result.append("OpenOFDM")
    if any(e[dec] for e in examples):
        result.append("E420Z")
    return " + ".join(result) or "unknown"


def build(asm, sim, codec, dj):
    records = {}
    seen = set()
    for name, (effect, calls) in sorted(OPS.items()):
        examples = []
        encoders = {}
        for call in calls:
            fn, words = encoder(asm, call)
            seen.add(fn.__name__)
            encoders[fn.__name__] = {
                "source": OF + f"ceva_asm.py#L{fn.__code__.co_firstlineno}",
                "parameters": [p.name for p in inspect.signature(fn).parameters.values()],
            }
            examples.append(example(name, "enc_" + call, words, asm, codec, sim))
        for text in TEXT_SAMPLES.get(name, ()):
            examples.append(example(name, None, codec.encode(text), asm, codec, sim))
        models = {x["model"] for x in examples}
        status = next(iter(models)) if len(models) == 1 else "partial"
        rules = timing(sim, examples)
        sources = {"OpenOFDM model": OF + "ceva_sim.py", "E420Z codec": EZ + "codec.py"}
        for row in DJ_ROWS.get(name, ()):
            sources[f"OpenDJI · row {row}"] = DJ + f"instructions.csv#L{row}"
        records[name] = {
            "id": name.lower(), "mnemonic": name, "aliases": ALIASES.get(name, []),
            "unit": name.split(".")[0] if "." in name else "Control",
            "syntax": next((e["text"] for e in examples if e["text_roundtrip"]), examples[0]["encoder"]),
            "effect": effect, "examples": examples, "encoders": encoders,
            "assembly": names(examples, "encoder", "text_roundtrip"),
            "decoding": names(examples, "openofdm_match", "text"),
            "simulation": status, "timing": "model" if rules else "untracked",
            "distances": rules, "sources": sources,
            "layouts": [], "fixed": [], "opendji_rows": DJ_ROWS.get(name, []),
        }
    check(seen == {n for n in vars(asm) if n.startswith("enc_")} - PSEUDO,
          "Standalone OpenOFDM encoder coverage changed")
    records["VA.vmpyxp"]["vps0_shifts"] = {str(k): v for k, v in asm.VPS0_SHIFT_TABLE.items()}
    records["VB.vlbf"]["field_codes"] = {k: f"{v:02X}" for k, v in asm.VLBF_FIELDS.items()}
    for name, row, note in (
        ("SC.cmpzs", 12, "OpenDJI reports 1 packet to a predicated store. The strict model requires 2."),
        ("LS0.vlddw", 25, "OpenDJI reports 3 packets from a vector load to a store. The model allows 1. Verify the actual path before relying on the shorter spacing."),
        ("LS1.vlddw", 25, "OpenDJI reports a load-to-store distance of 3 without naming a load unit. The model allows 1."),
        ("VB.vadd32", 24, "A separate OpenDJI timing row names VA for word addition and subtraction. No corresponding VA encoding is established by that row."),
        ("VB.vsub32", 24, "A separate OpenDJI timing row names VA for word addition and subtraction. No corresponding VA encoding is established by that row."),
    ):
        records[name]["timing_note"] = note
        records[name]["sources"]["OpenDJI timing"] = DJ + f"latencies.csv#L{row}"
    rows = {(r["pattern"], r["fixed_hex"]): i for i, r in dj["forms"].items()}
    check(len(rows) == len(dj["forms"]), "Overlapping form keys")
    for key, pattern, variants in codec.FORMS:
        op = records[pattern.split()[0].split("{")[0]]
        op["sources"]["E420Z layouts"] = EZ + "forms.py"
        for index, v in enumerate(variants):
            fixed = cells(v["fixed"])
            row = rows.pop((pattern, fixed), None)
            op["layouts"].append({
                "name": key, "pattern": pattern, "variant": index,
                "mask": cells(v["mask"]), "fixed": fixed,
                "fields": v["fields"], "signed": v["signed"], "same": v["same"],
                "categories": v["cats"], "opendji_row": row,
            })
            if row:
                op["sources"]["OpenDJI forms"] = DJ + "forms.csv"
    check(not rows, "Unmapped OpenDJI bit layouts")
    fixed_left = dict(codec.FIXED)
    for index, item in dj["fixed-encodings"].items():
        text = item["instruction"]
        op = records[text.split()[0].split("{")[0]]
        known = fixed_left.pop(text, None)
        if known:
            op["sources"]["E420Z fixed forms"] = EZ + "fixed.py"
        words = known or codec.encode(text)
        check(cells(words) == item["cells_execution_order"], f"Fixed encoding mismatch for {text}")
        op["sources"]["OpenDJI fixed"] = DJ + "fixed-encodings.csv"
        op["fixed"].append({"text": text, "cells": cells(words), "opendji_row": index,
                            "e420z": "fixed" if known else "formula"})
    check(not fixed_left, "Unmapped E420Z fixed forms")
    return {"schema": 1, "revisions": REVISIONS, "records": list(records.values())}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--opendji", type=Path, required=True, help="pinned public OpenDJI checkout root")
    parser.add_argument("--openofdm", type=Path, default=ROOT / "vendor/openofdm")
    parser.add_argument("--e420z", type=Path, default=ROOT / "vendor")
    parser.add_argument("--check", action="store_true", help="compare without updating")
    args = parser.parse_args()
    dsp = args.openofdm / "dsp"
    pkg = args.e420z / "cevax"
    for source, sha in {
        dsp / "ceva_asm.py": "be3cf183a7441eacc7d294937b67766c3d77266698aac78b95b45839497ec744",
        dsp / "ceva_sim.py": "553294f11bfec0ed770c15904479abb6e59abbfb5715f5b832c59785dbc29507",
        pkg / "forms.py": "5d136fb48225cd6bbf955dec55ab101397dabc7f45639fb55ecf2e11035b3ce5",
        pkg / "fixed.py": "a4c346adb074df623a54f503e6715d710803d021929846d8d198ff65985d6f77",
    }.items():
        check(digest(source) == sha, f"Expected pinned source for {source.name}")
    # The toolkit fork normalizes spaces around commas. Both codecs
    # produce the same catalog for canonical E420Z text.
    check(digest(pkg / "codec.py") in {
        "74eabc16f26adac04f18b013c69c978dec72f1ea629cf28a5929d87a696aef9a",
        "05d558a7550ee134a45e35abbe3b172dab4777177418f647fe8d2cd6edcf3d98",
    }, "Unexpected E420Z codec")
    sys.path[:0] = [str(dsp), str(args.e420z)]
    import ceva_asm
    import ceva_sim
    from cevax import codec
    from ceva_toolkit.catalog import render_html

    output = build(ceva_asm, ceva_sim, codec, opendji(args.opendji))
    raw = json.dumps(output, ensure_ascii=False, indent=2) + "\n"
    page = render_html(output)
    for file, contents in ((DATA, raw), (ROOT / "docs/isa.html", page)):
        if args.check:
            check(file.read_text(encoding="utf-8") == contents, f"Stale file {file.name}")
        else:
            file.write_text(contents, encoding="utf-8", newline="\n")
    print(f"Checked {len(output['records'])} groups against three pinned public sources.")


if __name__ == "__main__":
    main()
