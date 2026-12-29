# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read a pinned static G3 report. Only named vector shifts enter the simulator."""
import csv
from collections import Counter
from io import StringIO
import json
import argparse
from pathlib import Path

from common import ca, cells
from scan import classify, survey
from sources import g3_tables


def table(folder, name=""):
    path = folder / (f"g3-dsp-{name}.csv" if name else "g3-v2.csv")
    return list(csv.DictReader(StringIO(path.read_text(encoding="utf-8-sig"))))


def entries(row):
    # The pinned sample has a single reported split for each run. Do not
    # silently throw out a minority parse if applied to a different survey.
    (split,) = json.loads(row["dominant_entry_lengths"])
    lengths, count = split
    assert count == int(row["total_occurrences"])
    words = row["pattern_cells"].split()
    assert len(words) == int(row["length_cells"])
    parts = []
    for length in map(int, lengths.split("+")):
        assert 0 < length <= len(words)
        parts.append(words[:length])
        words = words[length:]
    assert not words
    return parts


def static_slots(path):
    """Count exact slots in a user-supplied plaintext container."""
    _, counts, _ = survey(path.read_bytes())
    slots = Counter()
    for (kind, _, encoding), count in counts.items():
        assert kind != "framing"
        slots[encoding] += count
    return slots


def known_forms():
    # Rebuild named forms from the operand descriptions, independent of
    # the incoming CSV. An exact encoding match is still a toolchain result.
    forms = [ca.enc_cmp_eq_imm5(0, 16 >> i, i, slot1=i != 0) for i in range(4)]
    forms += [ca.enc_vlddw(4, 11, parallel=True), ca.enc_vlddw(6, 10, unit=1, imm=64)]
    forms += [ca.enc_vb_vshiftw(10, i, 9) for i in (0, 1)]
    return {cells(form) for form in forms}


def verify_shifts():
    """Only known, named arithmetic operations enter the local software model."""
    from common import cs
    from struct import pack, unpack
    results = []
    for ctrl in [0, 1]:
        asm = ca.CevaAsm(0x2C0)
        asm.vshiftw("vi10", ctrl, "vi9", logical=False)
        asm.nop(8)
        asm.halt()
        _, program = asm.finalize()
        assert program[:2] == ca.enc_vb_vshiftw(10, ctrl, 9)
        for shift in (-16, -15, -4, -3, -1, 0, 1, 3, 4, 15, 16):
            for start in range(-32768, 32768, 32):
                # A permutation of all int16 values, with different neighbors per lane.
                lanes = [((i*11003 + 32768) % 65536)-32768 for i in range(start, start + 32)]
                source = list(unpack("<16I", pack("<32h", *lanes)))
                sim = cs.CevaSim(program, base_addr=0x2c0, strict_timing=True)
                sim.vux = 1
                sim.vreg[10] = source[:]
                sim.vreg[9] = [0x1234abcd]*16
                sim.vc[ctrl] = shift & 0xffffffff
                sim.vc[1-ctrl] = 2
                sim.run(max_packets=16)
                expect = [(n * (2**shift) if shift >= 0 else n // (2**(-shift))) % 65536 for n in lanes]
                assert sim.halted and not sim.hazards and sim.vreg[10] == source
                actual = unpack("<32H", pack("<16I", *sim.vreg[9]))
                assert list(actual) == expect, (ctrl, shift, start)
            results.append((ctrl, shift, 65536))
    return results

def evidence(part, pc, forms, registers, extensions):
    encoding = " ".join(part)
    head = part[0]
    kind, desc = classify([int(v, 16) for v in part], pc)
    if encoding in forms:
        assert kind == "openofdm"
        return ("shift model" if head == "BFDA" else "assembler match"), desc
    if kind == "openofdm":
        return "decoder only", desc
    if kind == "placeholder":
        return "unnamed field", desc
    if head == "3C81":
        return "context", "Possible decrement of loop counter lci0"
    if head == "3C7F":
        return "context", "Delayed return candidate from related-family and context evidence"
    if head == "8737":
        return "context", "Often near function exit (family evidence)"
    if head == "873A":
        return "context", "Often near function entry (family evidence)"
    if head in ("C73A", "CFEA"):
        return "related form", "Relation to " + ("873A" if head == "C73A" else "8FEA") + " unresolved"
    if encoding == "8FEA 0100":
        return "field model", "OpenDJI sub-op 0, accumulator 1. Possible clear"
    if head == "B3C8" and part[1] in registers:
        row = registers[part[1]]
        return "field model", f"OpenDJI register fields A={row['regA_name']}, B={row['regB_name']}. Effect open"
    if head in extensions:
        row = extensions[head]
        return "ambiguous boundary", (f"{row['boundary_starts']} starts, "
                                      f"{row['boundary_unk3_third_cells']} third cells in G3 corpus")
    if head[:2] in ("F8", "F9"):
        return "prefix", "Four-cell grouping, effect open"
    return "unresolved", ""


def main():
    if not __debug__:
        raise RuntimeError("Run without -O for validation")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tables", type=Path, help="Pinned G3 tables from sources.py")
    parser.add_argument("output", type=Path)
    parser.add_argument("--reference", type=Path, action="append", default=[],
                        help="Optional external container to compare, repeatable")
    args = parser.parse_args()
    g3_tables(args.tables)
    rows = table(args.tables)
    assert [int(r["rank"]) for r in rows] == list(range(1, 151))
    assert len({r["pattern_cells"] for r in rows}) == len(rows)
    previous = {r["pattern_cells"] for r in table(args.tables, "unknown-runs")}
    registers = {r["second_cell"]: r for r in table(args.tables, "b3c8-second-cell-model-v2")}
    extensions = {r["cell"]: r for r in table(args.tables, "boundary-v2-extension-absorption")}
    forms = known_forms()
    images = [static_slots(path) for path in args.reference]
    summary, details, distinct = [], [], set()
    tally = Counter()
    for row in rows:
        parts = entries(row)
        pc = int(row["example_addr"], 16)
        labels = []
        assert int(row["in_linear_top150"]) == int(row["pattern_cells"] in previous)
        for position, part in enumerate(parts, 1):
            enc = " ".join(part)
            distinct.add(enc)
            category, comment = evidence(part, pc, forms, registers, extensions)
            tally[category] += 1
            labels.append(category)
            details.append([row["rank"], position, len(part), category, comment,
                            *[slots[enc] for slots in images]])
            pc += len(part) * 2
        summary.append([row["rank"], row["total_occurrences"], row["variants_present"],
                        row["occurrences_g3_1400_live"], row["in_linear_top150"],
                        len(parts), "+".join(str(len(x)) for x in parts), " / ".join(labels)])
    assert forms <= distinct
    checks = verify_shifts()
    files = [
        ("runs", ["rank", "G3_runs", "variants", "G3_1400_runs", "linear_top_150",
                  "entries", "cell_counts", "evidence_in_order"], summary),
        ("entries", ["rank", "position", "cells", "evidence", "interpretation",
                     *[f"reference_{i+1}_slots" for i in range(len(images))]], details),
        ("simulation", ["control_register_index", "shift", "matched_halfwords"], checks),
    ]
    out = args.output
    out.mkdir(exist_ok=True, parents=True)
    for name, header, records in files:
        with (out / (name + ".csv")).open("w", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream, lineterminator="\n")
            writer.writerow(header)
            writer.writerows(records)
    print(f"{len(summary)} rows, {len(details)} entries, {len(distinct)} distinct sequences")
    print(tally)
    print("Matching halfwords in simulator:", sum(n for _, _, n in checks))
    print("Exact static matches by optional reference:", [sum(s[k] for k in distinct) for s in images])


if __name__ == "__main__":
    main()
