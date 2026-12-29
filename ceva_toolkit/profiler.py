# SPDX-License-Identifier: AGPL-3.0-or-later
"""Register and issue analysis of a packet stream, in the supplied order."""

import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from .backend import asm, sim


@dataclass(frozen=True)
class _Access:
    name: str
    port: str
    # One bit per four words. Bits 0/1 belong to VU0 and 2/3 to VU1.
    mask: int = 15

    def cells(self):
        if self.name.startswith(("vi", "vo")):
            return [(self.name, i) for i in range(4) if self.mask & (1 << i)]
        return [(self.name, 0)]


@dataclass(frozen=True)
class _Slot:
    unit: str
    op: str
    reads: tuple = ()
    writes: tuple = ()
    modeled: bool = True


_UNITS = ("VA", "VB", "LS0", "LS1", "SC", "S", "M0", "M1", "SQ")
_REG = re.compile(
    r"\b(?:vi(?:[0-9]|1[01])|vo[0-3]|vc[0-3]|[rg][0-7]|s[0-3]|sp|a(?:[0-9]|1[0-5])"
    r"|pr[sg]?[0-3]|lci0|modg|modu?[0-4]|stride[01]|vux|vps0|vmsn0|vsatmod|vrnd[xv])"
    r"(?:[lh])?\b"
)
_ALU = {"VB." + name for name in asm.VB_ALU_SPECS}
_DUAL = {"VB.vaddsub16", "VB.vswasw"}
_SHIFT = {"VB.vshift", "VB.vshiftw"}
_MATH = _ALU | _SHIFT | {"VA.vmpyxp"}
_VECTOR_HEADS = {
    *(op + "{8op}" for op in _ALU),
    *(op + "{8op," + mode + "}" for op in _SHIFT for mode in ("ar", "lg")),
    "VA.vmpyxp{8op}", "VA.vmpyxp{8op,conj}", "VB.vaddsub16{8op}", "VB.vswasw{8op,pm}",
    "VB.vtransdw{4dw,2op}", "VB.vmovi", "VB.vmova{1op}", "VB.vmova{4op,vu0}",
    "VB.vmova{4op,vu1}", "VB.vfill{8op,dw}", "VB.vlbf",
}


@lru_cache(maxsize=4096)
def _decode(text):
    """Interpret the OpenOFDM decode_one dialect. Unknowns end data flow."""
    fields = text.strip().removeprefix("||").split(maxsplit=1)
    head = fields[0] if fields else ""
    args = fields[1] if len(fields) > 1 else ""
    op = head.partition("{")[0]
    unit = op.partition(".")[0]
    if op in {"halt", "ret"}:
        unit = "SQ"
    elif op == "nop":
        unit = "NOP"
    elif op == "cmp.eq":
        unit = "CMP"
    elif unit not in _UNITS:
        unit = "?"
    unknown = _Slot(unit, op or "?", modeled=False)
    if unit in {"VA", "VB"} and head not in _VECTOR_HEADS:
        return unknown
    regs = [r.rstrip("lh") if r.startswith("a") else r for r in _REG.findall(args)]
    n = len(regs)

    def rw(src, dst, read_port, write_port, mask=15):
        return _Slot(unit, op, tuple(_Access(r, read_port) for r in src),
                     tuple(_Access(r, write_port, mask) for r in dst))

    if op in {"nop", "halt", "ret"}:
        return _Slot(unit, op)
    if (op in _ALU or op in _SHIFT) and n == 3:
        return rw(regs[:2], regs[2:], "vb", "vb_vxor" if op == "VB.vxor" else "vb_alu")
    if op == "VA.vmpyxp" and n == 3:
        return rw(regs[:2] + ["vps0"], regs[2:], "va", "va")
    if op in _DUAL and n == 4:
        a, b = ("vb", "vb_alu") if op == "VB.vaddsub16" else ("vb_vswasw", "vb_vswasw")
        return rw(regs[:2], regs[2:], a, b)
    if op == "VB.vtransdw" and n == 6:
        # Both VUs update either the low or high four words of each result.
        return rw(regs[:4], regs[4:], "vb", "vb_alu", 10 if args.endswith("[4]") else 5)
    if op == "VB.vmovi" and n == 1:
        return rw([], regs, "", "vb_vmovi")
    if op == "VB.vmova" and regs == ["a0", "vc0"]:
        return rw(regs[:1], regs[1:], "vb", "vb_vmova_vc")
    if op == "VB.vmova" and n == 2 and regs[1] == "vi4":
        offset = 8 if "vu1" in head else 0
        return rw([f"a{i+offset}" for i in range(4)], ["vi4"], "vb", "vb_alu", 4 if offset else 1)
    if op == "VB.vfill" and n == 2:
        return rw(regs[:1], regs[1:], "vb", "vb_alu")
    if op in {"SC.lbf", "VB.vlbf"} and n == 1:
        return rw([], regs, "", "mode")
    if unit in {"LS0", "LS1"} and op.split(".")[-1] in {"ld", "st", "vlddw", "vstdw"}:
        if head.partition(".")[2] not in {"ld{dw}", "ld{dw,u}", "ld{2dw}", "st{dw}", "st{2dw}",
                                          "vlddw{8dw}", "vlddw{8dw,vu0}", "vlddw{8dw,vu1}",
                                          "vstdw{8dw}", "vstdw{8dw,concat}"}:
            return unknown
        m = re.search(r"\((r[0-7])\)([+-]?)(s[0-3])?", args)
        if not m:
            return unknown
        ptr, inc, step = m.groups()
        store = op.endswith(("st", "vstdw"))
        data = _REG.findall(args[:m.start()] if store else args[m.end():])
        if len(data) != (2 if "2dw" in head else 1):
            return unknown
        reads = [_Access(ptr, "ls0_addr")]
        writes = [_Access(ptr, "post_inc")] if inc else []
        if "?" in args:
            pred = re.search(r"\?(prs[0-3]|prg[0-2])$", args)
            if inc or not store or not pred:
                return unknown  # predicates may suppress a pointer update
            reads.append(_Access(pred[1], "st_pred"))
        if step:
            reads.append(_Access(step, "ls0_addr"))
        if store:
            reads.extend(_Access(r, "vstdw" if op.endswith("vstdw") else "ls0_st_val") for r in data)
            if data[0].startswith("a"):
                reads.append(_Access("modg", "generic"))
        elif op.endswith("vlddw"):
            mask = 3 if "vu0" in head else 12 if "vu1" in head else 15
            writes.append(_Access(data[0], "vlddw", mask))
            if mask == 15:
                reads.extend(_Access(r, "generic") for r in ("stride0", "stride1"))
        else:
            writes.extend(_Access(r, "ls0_ld") for r in data)
        return _Slot(unit, op, tuple(reads), tuple(writes))
    if op in {"SC.mov", "SC.mov12", "S.mov"} and args.startswith("#") and n == 1:
        port = "mode" if regs[0] == "modg" else "sc_mov_imm" if unit == "SC" else "s_mov_imm"
        return rw([], regs, "", port)
    if op == "SC.mov" and n == 2:
        port = "sc_mov_ar" if regs[0].startswith("a") else "sc_mov_rr"
        return rw(regs[:1], regs[1:], port, port)
    if op in {"S.mov", "S.shift", "S.and", "S.or", "S.xor"} and n == 2:
        return rw(regs[:1] if op in {"S.mov", "S.shift"} else regs, regs[1:],
                  "s_alu", "s_and" if op == "S.and" else "s_alu")
    if unit in {"M0", "M1"} and n in {2, 3}:
        kind = op.split(".")[-1]
        if kind in {"add", "sub", "mac", "mpy", "abs", "neg"}:
            return rw(regs if kind == "mac" else regs[:-1], regs[-1:], "m_alu",
                      "m_add" if kind in {"add", "sub"} else "m_alu")
    if op in {"SC.cmpzs", "SC.adds", "SC.tsts", "cmp.eq"} and n == 2:
        port = {"SC.adds": "sc_adds", "cmp.eq": "cmp_eq"}.get(op, "sc_cmpzs")
        return rw(regs[:1], regs[1:], port, port)
    if op == "SC.in" and n == 2:
        return rw(regs[:1], regs[1:], "generic", "cpm_in")
    if op == "SC.out" and n == 2:
        return rw(regs, [], "generic", "")
    if op in {"SQ.eint", "SQ.dint"}:
        return rw([], ["irq_enabled"], "", "mode")
    if op in {"SQ.set", "SQ.rst"}:
        field = "imask" if op == "SQ.set" else "ipendt"
        return rw([field], [field], "generic", "mode")
    if op == "SQ.mov" and n == 2 and regs[1] == "lci0" and "?" not in args:
        return rw(regs[:1], regs[1:], "sq_lci0", "sq_mov_lci0")
    if op == "SQ.bkrep" and regs == ["lci0"]:
        return rw(regs, [], "sq_bkrep", "")
    if op == "SQ.modlci" and regs == ["lci0"]:
        return rw(regs, regs, "generic", "sq_modlci")
    if op in {"SQ.brr", "SQ.br", "SQ.br2", "SQ.br0", "SQ.call"} and ("?" not in args or n == 1):
        return rw(regs, [], "branch", "")
    return unknown


def _slot_view(s, text):
    return {"text": text, "op": s.op, "unit": s.unit, "modeled": s.modeled,
            "reads": sorted({r.name for r in s.reads}), "writes": sorted({r.name for r in s.writes})}


def analyze(packets):
    """Analyze decoded packets in issue order, preserving repeated PCs and parallel siblings."""
    rows, edges, hazards, parents = [], [], [], []
    writers, readers = {}, defaultdict(set)
    slots, busy, ops = Counter(), Counter(), Counter()
    nop_count = unmodeled = 0
    for i, packet in enumerate(packets):
        pc, raw = packet["pc"], packet["slots"]
        if type(pc) is not int or not 0 <= pc <= 0xffffffff or not isinstance(raw, (list, tuple)) or not raw:
            raise ValueError(f"Expected a byte PC and at least one slot in packet {i}")
        if not all(isinstance(text, str) for text in raw):
            raise ValueError(f"Expected decoded slot text in packet {i}")
        group = [_decode(text) for text in raw]
        units = [s.unit for s in group]
        slots.update(units)
        busy.update(sorted(set(units)))
        ops.update(s.op for s in group)
        nop_count += int(all(u == "NOP" for u in units))
        unmodeled += sum(not s.modeled for s in group)
        row = {"pc": pc, "slots": [_slot_view(s, t) for s, t in zip(group, raw)],
               "earliest": 0, "last_use": {}}
        rows.append(row)
        parents.append(None)
        if "VB" in units and any(t.strip().removeprefix("||").strip().startswith("LS1.ld{2dw") for t in raw):
            hazards.append({"packet": i, "kind": "bundle", "detail": "VB with LS1.ld{2dw}"})
        if {"M0", "M1"} <= set(units) and any(s.op in _DUAL for s in group):
            hazards.append({"packet": i, "kind": "bundle", "detail": "Dual-output VB with M0 and M1"})
        if len(group) > 1:
            for s in group:
                for w in s.writes:
                    if w.port == "mode" and any(other is not s and any(r.name == w.name for r in other.reads)
                                                for other in group):
                        detail = f"Sibling slot reads changing mode {w.name}"
                        hazards.append({"packet": i, "kind": "bundle", "detail": detail})
        if any(not s.modeled for s in group):
            writers.clear()
            readers.clear()
            continue

        # Sibling slots see the previous packet's state. Collect all reads
        # before committing writes, including partial vector updates.
        incoming, updates, seen = {}, {}, set()
        for s in group:
            for r in s.reads:
                for cell in r.cells():
                    seen.add(cell)
                    if cell in writers:
                        src, producer = writers[cell]
                        key = (src, r.name, "RAW")
                        gap = sim.required_distance(producer, r.port, strict=True)
                        incoming[key] = max(gap, incoming.get(key, 0))
            for w in s.writes:
                cells = w.cells()
                if any(cell in updates for cell in cells):
                    hazards.append({"packet": i, "kind": "WAW", "detail": f"Overlapping writes to {w.name}"})
                for cell in cells:
                    if cell in writers:
                        incoming[writers[cell][0], w.name, "WAW"] = 1
                    for src in readers.pop(cell, ()):
                        incoming[src, w.name, "WAR"] = 1
                    updates[cell] = (i, w.port)
        for cell in seen - updates.keys():
            readers[cell].add(i)
        writers.update(updates)
        for (src, reg, kind), gap in sorted(incoming.items()):
            edges.append({"from": src, "to": i, "kind": kind, "reg": reg,
                          "distance": i - src, "required": gap})
            if kind == "RAW":
                rows[src]["last_use"][reg] = i
            if i - src < gap:
                detail = f"{reg} read {i - src} after packet {src}, needs {gap}"
                hazards.append({"packet": i, "kind": kind, "detail": detail})
            start = rows[src]["earliest"] + gap
            if start > row["earliest"]:
                row["earliest"], parents[i] = start, src

    critical = []
    active = (j for j, row in enumerate(rows) if any(s["unit"] != "NOP" for s in row["slots"]))
    tail = max(active, key=lambda j: rows[j]["earliest"], default=None)
    while tail is not None:
        critical.append(tail)
        tail = parents[tail]
    units = {u: {"slots": slots[u], "busy": busy[u]} for u in (*_UNITS, "CMP", "NOP", "?") if slots[u]}
    summary = {
        "packets": len(rows), "slots": slots.total(), "distinct_pcs": len({r["pc"] for r in rows}),
        "nop_packets": nop_count, "unmodeled": unmodeled, "hazards": len(hazards),
        "unit_bound": max(slots[u] for u in _UNITS),
        "dependency_bound": rows[critical[0]]["earliest"] + 1 if critical else 0,
    }
    return {"schema": 1, "summary": summary, "units": units, "instructions": dict(ops.most_common()),
            "packets": rows, "edges": edges, "hazards": hazards, "critical_path": critical[::-1],
            "opportunities": _opportunities(rows, edges, hazards)}


def _opportunities(rows, edges, hazards):
    """Screen one cut at a time. Cutting before j shortens all edges crossing that boundary."""
    changes = [0] * (len(rows) + 1)
    for edge in edges:
        if edge["distance"] <= edge["required"]:
            changes[edge["from"] + 1] += 1
            changes[edge["to"] + 1] -= 1
    result = {"nop_slack": [], "va_vb_pairs": []}
    bad = {h["packet"] for h in hazards}
    blocked = 0
    for i, row in enumerate(rows):
        blocked += changes[i]
        if blocked or i in bad or i-1 in bad:
            continue
        # Avoid unknown, control-flow and exceptional regions locally.
        window = rows[max(0, i-4):i+5]
        if any(not s["modeled"] or (s["unit"] == "SQ" and not (r is rows[-1] and s["op"] == "halt"))
               for r in window for s in r["slots"]):
            continue
        if all(s["unit"] == "NOP" for s in row["slots"]):
            result["nop_slack"].append(i)
        if i and len(row["slots"]) == len(rows[i-1]["slots"]) == 1:
            a, b = rows[i-1]["slots"][0], row["slots"][0]
            if {a["unit"], b["unit"]} == {"VA", "VB"} and a["op"] in _MATH and b["op"] in _MATH:
                result["va_vb_pairs"].append(i-1)
    return result


def render(report):
    """Return a portable report without referencing scripts or styles over the network."""
    template = Path(__file__).with_name("profile_template.html").read_text(encoding="utf-8")
    data = json.dumps(report, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
    return template.replace("__PROFILE_DATA__", data.replace("<", "\\u003c"))
