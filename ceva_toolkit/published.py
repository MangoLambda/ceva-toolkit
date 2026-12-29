# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read the expected result blocks in the pinned E420Z vector examples.

The inputs and outputs come from the published source. The only calculation
using the assembler is a separate layout check on the two timing examples.
"""
from __future__ import annotations

from hashlib import sha256
import re

from .backend import VENDOR, cevax

REVISION = "71dff17e6c311241040215ccd0bdf63d49acd55c"
BASE = "https://github.com/E420Z/Dji-N3-G3-ceva-x-dsp-sdk-asm-dsm/blob/" + REVISION
# SHA-256 over each lexically sorted filename, NUL, LF-normalized source, NUL.
# Changing the corpus requires reviewing the output partitions and source lines.
CORPUS = "04be246eef58ef2fe6788ebeb23994b19df0b99ec0120cfaae63d58e15723a8d"

# For each 64-byte result identify the relevant operation in the example.
# These source lines are descriptive. No instructions are run.
_BLOCKS = {
    "vec_add16": [(19, "Packed halfword addition with carries confined to each lane.")],
    "vec_copy": [(14, "The last word was overwritten with the post-load pointer.")],
    "vec_fill_sub16": [(22, "Subtract a broadcast 0x00030001 in packed halfwords.")],
    "vec_ld_ls1": [(18, "LS1 replaces an earlier LS0 load into the same register.")],
    "vec_ld_memcpy": [(18, "The last word was overwritten with the LS1 post-load pointer.")],
    "vec_ld_offset": [(15 + 7*i, f"Vector load from base plus {n} bytes.")
                      for i, n in enumerate((0, 32, 8, 4))],
    "vec_ld_stride": [(17, "Two distinct halves. The last word contains the post-load pointer.")],
    "vec_loop_pack": [(43, f"Iteration {i} of a four-pass streaming add.") for i in range(1, 5)],
    "vec_mpy": [(21, "Signed real products with both starting halfwords low.")],
    "vec_mpy_lanes": [(21, "Real products from vi1[2] low and vi2[0] high.")],
    "vec_ops32": [(22 + 7*i, "Independent 32-bit words on both units.") for i in range(4)],
    "vec_shift": [(25 + 13*i, f"Signed count in vc0 is {n}.")
                  for i, n in enumerate((-4, -31, 16, -4, 4))],
    "vec_unit_move": [(27, "Two unit-selective moves leave the unselected words at the fill value.")],
}

# (section, producer line, consumer lines, first valid distance reported
# by the authors, line of the corresponding claim in docs/VECTOR.md).
_TIMING = {
    "vec_latency": [
        ("A", 69, (70, 71, 72, 73), 3, 99),
        ("B", 106, (107, 108, 109, 110, 111), 1, 101),
        ("C", 147, (148, 149, 150, 151), 1, 102),
        ("D", 162, (163, 164, 165, 166), 3, 104),
    ],
    "vec_latency2": [
        ("T1", 98, (99, 100, 101), 3, 99),
        ("T2", 129, (131, 132), 3, 99),
        ("T3", 156, (158, 159), 2, 100),
        ("T4", 171, (172, 173, 174, 176), 1, 103),
        ("T5", 197, (198, 199, 200), 2, 105),
    ],
}

# The public table labels these three selected modes with all-zero results.
# None records that claim without treating a zero vector as a zero-bit shift.
_REPORTED_SHIFT = (16, 15, 15, 14, 13, 12, None, None, 11, 10, 9, 8, 7, 6, 5, 4, None)


def _packed_positions(lines):
    """Compare written issue positions against the pinned pack assembler."""
    # Both examples consist of one instruction per source line with no
    # labels or directives. Every skipped logical cell is a one-packet NOP.
    code = [(i, op) for i, op in enumerate(lines, 1) if op]
    listing = cevax.assemble("\n".join(lines), layout="pack").listing
    if [entry[2] for entry in listing] != [op for _, op in code]:
        raise ValueError("timing source no longer corresponds to its listing")
    next_pc = padding = 0
    positions = {}
    for n, ((line, _), (pc, words, _)) in enumerate(zip(code, listing)):
        padding += (pc - next_pc) // 2
        positions[line] = (n, n + padding)
        next_pc = pc + len(words) * 2
    return positions


def _timing(name, lines):
    positions = _packed_positions(lines)
    if name == "vec_latency2":
        yield 94, {"kind": "timing-control", "section": "T1"}, "Old-value control before the producer."
    for section, producer, consumers, minimum, doc in _TIMING[name]:
        for consumer in consumers:
            written, packed = (b - a for a, b in zip(positions[producer], positions[consumer]))
            context = dict(kind="timing", section=section, consumer=lines[consumer-1],
                           consumer_line=consumer, source_distance=written, packed_distance=packed,
                           reported_minimum=minimum, report=f"{BASE}/docs/VECTOR.md#L{doc}")
            note = f"{section} reports the stored result for the dependent operation."
            if written != packed:
                note += " Reassembly inserts padding. The original executed distance is uncertain."
            yield producer, context, note


def _blocks(name, lines):
    if name in _TIMING:
        yield from _timing(name, lines)
    elif name in _BLOCKS:
        for line, note in _BLOCKS[name]:
            yield line, {"kind": "vector"}, note
    elif name in ("vec_cmpy_scale", "vec_cmpy_conj", "vec_vps_scan"):
        # Keep both mode-4 observations. They have distinct source references.
        mode = None
        for n, op in enumerate(lines, 1):
            if match := re.fullmatch(r"VB\.vlbf #(0x\w+),vps0", op):
                mode = int(match[1], 0)
            if op.startswith("VA.vmpyxp{8op,conj}"):
                if mode is None:
                    raise ValueError("missing mode for complex multiply")
                yield n, {"kind": "mode", "vps0": mode, "vmsn0": 3,
                          "reported_right_shift": _REPORTED_SHIFT[mode],
                          "report": f"{BASE}/docs/VECTOR.md#L81-L90"}, (
                    f"Conjugate complex products with vps0={mode} on the published input.")
                mode = None
    else:
        raise ValueError(f"unclassified vector example {name}")


def _example(filename, text):
    memory = {}
    expected = None
    for key, base, data in re.findall(r"^// (input|expect):\s+(0x\w+) = (.+)$", text, re.M):
        words = [int(w, 0) for w in data.split(",")]
        if not all(0 <= w <= 0xffffffff for w in words):
            raise ValueError(f"invalid word in {filename}")
        if key == "input":
            memory[base] = words
        else:
            dest, expected = int(base, 0), words
    name = filename.removesuffix(".s")
    lines = [s.partition("//")[0].strip() for s in text.splitlines()]
    blocks = list(_blocks(name, lines))
    if not expected or len(expected) != 16 * len(blocks):
        raise ValueError(f"result count mismatch in {filename}")
    for index, (line, context, note) in enumerate(blocks):
        op = lines[line-1]
        output = expected[index * 16:(index + 1) * 16]
        if context["kind"] == "mode" and not any(output):
            note += " All outputs were zero for this input. Other inputs remain open."
        yield {
            "id": f"e420z-{name}-{index:02d}",
            "instruction": op.split("{")[0].split()[0],
            "source": f"{BASE}/examples/vector/{filename}#L{line}",
            "inputs": dict(example=filename, operation=op, memory={k: v[:] for k, v in memory.items()},
                           result_address=hex(dest + 64 * index), **context),
            "outputs": output,
            "notes": "Published E420Z example. " + note,
        }


def rows() -> list[dict]:
    """Return 76 reported 16-word blocks from the 18 pinned vector programs."""
    directory = VENDOR / "examples" / "vector"
    files = sorted(directory.glob("*.s"), key=lambda path: path.name)
    sources = [(p.name, p.read_bytes().replace(b"\r\n", b"\n")) for p in files]
    digest = sha256()
    for filename, data in sources:
        digest.update(filename.encode() + b"\0" + data + b"\0")
    if digest.hexdigest() != CORPUS:
        raise ValueError("missing or modified E420Z vector examples")
    return [row for name, data in sources for row in _example(name, data.decode("utf-8"))]
