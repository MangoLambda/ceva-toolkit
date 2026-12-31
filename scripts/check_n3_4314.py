# SPDX-License-Identifier: AGPL-3.0-or-later
"""Replay public N3 samples and cross-check the packet hypotheses without a target."""
import csv
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

DATA = Path(__file__).resolve().parents[1] / "findings" / "n3"
MASK = 0xffffffff


def check(ok, label):
    if not ok:
        raise ValueError(label)


def rows(name):
    with (DATA / (name + ".csv")).open(encoding="utf8", newline="") as f:
        return list(csv.DictReader(f))


def signed(x, width):
    bit = 1 << (width - 1)
    return (x & (bit - 1)) - (x & bit)


def fields(key):
    check(re.fullmatch(r"[0-9A-F]{4}( [0-9A-F]{4}){0,5}", key), "encoding")
    return [int(v, 16) for v in key.split()]


def coverage(data):
    scopes = {r["encoding"]: r["scope"] for r in data}
    check(len(scopes) == len(data) == 4314, "duplicate or missing encoding")
    for e in scopes:
        fields(e)
    check(Counter(scopes.values()) == {"standalone": 3270, "isolated member": 880,
                                       "packet only": 164}, "scope totals")
    baseline = rows("hardware-coverage")
    check(len(baseline) == 3156, "historical cut")
    for r in baseline:
        expected = "standalone" if r["standalone"] == "1" else "packet only"
        check(scopes[r["encoding"]] == expected, "legacy scope changed")
    return scopes


def products(samples, scopes):
    remaining = defaultdict(lambda: set(("ss", "su", "us", "uu")))
    counts = Counter()
    for r in samples:
        e = r["encoding"]
        h, t = fields(e)
        check(h in (0x89cc, 0x8bcc, 0x89d8, 0x8bd8) and scopes[e] != "packet only", "product scope")
        check(bool(r["initial"]) == (h & 255 == 0xcc), "accumulator")
        x = (int(r["x"], 16) >> (0 if t & 0x4000 else 16)) & 65535
        y = (int(r["y"], 16) >> (0 if t & 0x8000 else 16)) & 65535
        seed = int(r["initial"] or "0", 16)
        for mode in list(remaining[e]):
            a = x if mode[0] == "u" else signed(x, 16)
            b = y if mode[1] == "u" else signed(y, 16)
            if (a * b + seed) & MASK != int(r["measured"], 16):
                remaining[e].remove(mode)
        check(("ss", "su", "us", "uu")[t >> 12 & 3] in remaining[e], "product mismatch " + e)
        counts[e] += 1
    check(Counter(counts.values()) == {2: 88, 3: 19, 4: 13}, "product samples")
    check({e for e in scopes if e[:4] in ("89CC", "8BCC", "89D8", "8BD8")
           and scopes[e] != "packet only"} == set(counts), "product coverage")
    check(Counter("|".join(sorted(v)) for v in remaining.values()) ==
          {"ss": 11, "su": 5, "us": 5, "uu": 98, "su|us": 1}, "sign census")
    check(remaining.get("89D8 E200") == {"su", "us"}, "operand alias")


def predicates(samples, scopes):
    errors = Counter()
    check(len(samples) == 72 and len({r["encoding"] for r in samples}) == 6, "marker count")
    for omit, issue in zip(samples[::2], samples[1::2], strict=True):
        e = issue["encoding"]
        h, t = fields(e)
        check(e in scopes and scopes[e] != "packet only" and h in (0x89d4, 0x89d5)
              and (t >> 12 & 3) == 1, "predicate scope")
        check(omit == dict(issue, omitted="1", taken=issue["seed"]) and issue["omitted"] == "0",
              "omission control")
        x = int(issue["input_hex"], 16)
        u = (h & 1) * 64 + (t >> 14) * 16 + (t >> 4 & 15)
        for width in range(4, 8):
            for sign in ("s", "u"):
                literal = signed(u, width) if sign == "s" else u % (1 << width)
                errors[sign + str(width)] += (x != (literal & MASK)) != bool(int(issue["taken"]))
    check(errors["s7"] == 0 and all(errors[k] > 0 for k in errors if k != "s7"), "predicate fit")
    return dict(errors)


def wide(data):
    groups = defaultdict(list)
    slots = defaultdict(set)
    check(len(data) == 154 and len({x["encoding"] for x in data}) == 112, "wide inventory")
    for r in data:
        h, t, *tail = fields(r["encoding"])
        offset = int(r["address_offset"])
        base = int(r["slot_base"])
        selector = int(r["selector"])
        label = r["role"]
        if label.startswith("phase"):
            phase = t & 1
            check(h in (0xa788, 0x8788) and t & 0x3fc6 == 0x2006 and t >> 14 == selector
                  and label == f"phase{phase}", "paired selector")
            reg = int(r["reg"])
            a, b, *more = fields(r["source_key"])
            check((t >> 3 & 7) == reg == (b >> 5 & 31) and b & 31 == 8
                  and a & 0xbffc == 0xb394, "pointer fields")
            distance = int(r["source_upper"]) * 256
            check(offset == -distance - (a & 3) * 64 - (b >> 10) and
                  offset == base + 64 + phase * 8, "pointer difference")
            if more:
                check(distance == (more[0] & 1023) * 256, "inline upper field")
            if r["producer_extension"] == "none":
                check(distance == 0, "bare pointer")
        else:
            if label == "companion":
                check(h & 0x9ffe == 0x87da and t & 0x7e07 == 0x1007, "companion")
            else:
                check(h & 0x9ffe == 0x87f8 and t & 0x7e07 == (0x4004 if label == "head4" else 0x4000),
                      "slot head")
            check(signed(int(r["upper"]), 10) * 64 + (t >> 3 & 63) == offset, "slot extension")
            check(((h & 1) << 1 | t >> 15) == selector and (t >> 3 & 63) == offset % 64,
                  "frame fields")
            if tail:
                check(signed(tail[0], 10) * 64 + (t >> 3 & 63) == offset, "frame extension")
            check(offset - base == (64 if label == "companion" else 0), "frame offset")
        groups[r["group_pc"], selector].append((label, selector, r["frame"], base))
        slots[r["frame"], base].add(label)
    patterns = Counter()
    for g in groups.values():
        check(len({x[1:] for x in g}) == 1, "mixed slot")
        patterns[tuple(x[0] for x in g)] += 1
    check(patterns == {("head0", "companion"): 29, ("head4", "phase0", "phase1"): 32}, "wide groups")
    check(len(slots) == 23 and sum(len(s) == 5 for s in slots.values()) == 22, "slot reuse")
    for frame, base in slots:
        check(all(abs(b - base) >= 80 for f, b in slots if f == frame and b != base), "slot overlap")


def vectors(data, disputes):
    check(len(data) == 851 and len({x["encoding"] for x in data}) == 306, "vector inventory")
    check(len(disputes) == 44 and len({x["encoding"] for x in disputes}) == 39, "field conflicts")
    conflicts = {(x["pc"], x["slot"]): x for x in disputes}
    matched = immediate = 0
    for r in data:
        h, t = fields(r["body"])
        check(t >> 3 & 7 == int(r["pointer"]), "pointer")
        u = int(r["upper"])
        if r["mode"] == "none":
            step = {0: "0", 1: "32", 3: "s0", 4: "s1", 5: "s2", 7: "unknown"}[t >> 6 & 7]
        else:
            step = str(signed((u << 2) | (h >> 1 & 3), 12) * 16)
        check(step == r["step"], "vector step")
        if r["reference"]:
            ref = fields(r["reference"])
            expected = [h, t] if r["mode"] == "none" else [h | 0x4000, t, 0x3800 | u]
            check(ref == expected, "vector reference")
            immediate += len(ref) == 3
        conflict = conflicts.get((r["pc"], r["slot"]))
        if conflict:
            matched += 1
            check(conflict["encoding"] == r["encoding"] and
                  conflict["candidate_field"] == ("" if r["mode"] == "none" else f"{0x3800|u:04X}"),
                  "field mismatch")
    check((matched, immediate) == (38, 477), "vector cross-check")


def audit():
    stats = json.loads((DATA / "snapshot-4314.json").read_text(encoding="utf8"))
    scopes = coverage(rows("coverage-4314"))
    products(rows("product-samples"), scopes)
    check(predicates(rows("predicate-samples"), scopes) == stats["sign-markers"]["disagreements"],
          "predicate totals")
    wide(rows("wide-accesses"))
    vectors(rows("vector-operands"), rows("field-conflicts"))
    check(stats["live4001"]["cumulative_scoped"] == len(scopes), "snapshot")
    return "4,314 scoped keys, 285 product and 72 predicate trials, 61 wide groups, 851 vector sites"


if __name__ == "__main__":
    print(audit())
