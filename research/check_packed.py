# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare two known standalone arithmetic families to integer oracles, offline.

Only the assembler supplies words to CevaSim. The CSV selects register names
and supplies a text comparison for re-encoding. No packets from it are run.
"""
import argparse
from collections import Counter
import csv
import json
from pathlib import Path
import re

from common import ca, cs, cells, require


ADD = "VB.vaddsub16{8op}"
MUL = "VA.vmpyxp{8op,conj}"
VALUES = (-32768, -32767, -24576, -16385, -16384, -3, -2, -1,
          0, 1, 2, 3, 16383, 16384, 32766, 32767)


def forms(path):
    """Validate every packed fit before any simulation begins."""
    counts = Counter()
    with path.open(encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        require({"kind", "description", "reconstructed"} <= set(reader.fieldnames or []),
                "expected the extensions.csv export")
        for row in reader:
            if row["kind"] != "packed_fit":
                continue
            name, _, args = row["description"].partition(" ")
            require(name in (ADD, MUL), f"row {reader.line_num}: unsupported packed fit")
            tokens = args.split(", ")
            require(len(tokens) == (4 if name == ADD else 3) and
                    all(re.fullmatch(r"vi(?:[0-9]|10|11)\[0\]", s) for s in tokens),
                    f"row {reader.line_num}: unexpected register layout")
            regs = tuple(int(s[2:-3]) for s in tokens)
            require(regs[0] != regs[1] and (name != ADD or regs[2] != regs[3]),
                    "need distinct inputs and distinct outputs")
            words = assemble(name, regs)
            require(cells(words) == row["reconstructed"], f"row {reader.line_num}: round trip failed")
            counts[name, regs] += 1
    require(counts, "no packed fits")
    return counts


def assemble(name, regs):
    if name == ADD:
        return ca.enc_vb_vaddsub16(*regs)
    require(name == MUL, "unsupported arithmetic")
    return ca.enc_va_vmpyxp(*regs, conj=True)


def packed(x, y):
    return (x % 65536) + (y % 65536) * 65536


def blocks():
    # The odd multiplier permutes all 16**4 tuples across 16 distinct lanes.
    for pos in range(0, 65536, 16):
        left, right, sums, diffs, products = [], [], [], [], []
        for lane in range(pos, pos+16):
            i = (40503 * lane + 12345) % 65536
            a, b, c, d = (VALUES[(i >> s) & 15] for s in (0,4,8,12))
            left.append(packed(a,b))
            right.append(packed(c,d))
            sums.append(packed(a+c,b+d))
            diffs.append(packed(a-c,b-d))
            # Exact integer intermediate, floor division and component wrap.
            products.append(packed((a*c+b*d)//32768, (b*c-a*d)//32768))
        yield left, right, sums, diffs, products


def check(path):
    selected = forms(path)
    fixtures = list(blocks())
    summary = {}
    for (name, regs), hits in selected.items():
        family = summary.setdefault(name, dict(sites=0, forms=0, in_place=0,
                                               vector_cases=0, halfword_results=0))
        family["sites"] += hits
        family["forms"] += 1
        family["in_place"] += int(bool(set(regs[:2]) & set(regs[2:])))
        # Avoid dependencies between test invocations, including in-place forms.
        asm = ca.CevaAsm(0x2c0)
        asm.emit(assemble(name, regs))
        asm.nop(8)
        _, words = asm.finalize()
        sim = cs.CevaSim(words, base_addr=0x2c0, strict_timing=True, check_vps0=True)
        sim.vux = 1
        sim.vlbf.update(vps0=1, vmsn0=3, vsatmod=15, vrndx=0, vrndv=0)
        sentinel = [[(r+1)*65537 + k for k in range(16)] for r in range(16)]
        for n,(left, right, sums, diffs, products) in enumerate(fixtures):
            before = sentinel.copy()
            before[regs[0]], before[regs[1]] = left, right
            sim.vreg = [v[:] for v in before]
            expected = before.copy()
            expected[regs[2]] = sums if name == ADD else products
            if name == ADD:
                expected[regs[3]] = diffs
            sim.run(max_packets=sim.pkt+32)
            require(not sim.hazards and not sim.halted and sim.vreg == expected,
                    f"{name} register tuple {regs} block {n} mismatch")
        family["vector_cases"] += len(fixtures)
        family["halfword_results"] += len(fixtures)*32*(len(regs)-2)
    return summary


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("extensions", type=Path)
    print(json.dumps(check(cli.parse_args().extensions), indent=2))
