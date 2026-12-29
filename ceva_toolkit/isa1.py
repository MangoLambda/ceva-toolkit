# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fixed, source-only arithmetic replacement for the ISA1 16-row test slot.

Produces independent copies of arith.py. This module never opens an existing
worker tree, launches a service, imports a device binary or contacts hardware.
"""
from hashlib import sha256
from pathlib import Path
import struct

from . import program, ram

BASE = 2176
OFFSET = 2432
ROWS = 14
POISON = [0xd00d0200 | lane for lane in range(16)]
# Twelve result vectors per variant plus the identification and control rows.
# Leave margin for the surrounding worker and worst-case alignment.
MAX_BODY = 1088


def _row(words):
    return struct.pack("<16I", *words)


def _body(case):
    # The original worker resumes after arith_end, so omit the terminal halt
    # and line padding. All of the scheduled arithmetic before it stays intact.
    words = program.assemble(case["source"])
    rows = program.listing(words)
    stop, = [p["pc"] for p in rows if p["slots"] == ["halt"]]
    return words[:stop // 2]


def _groups(plan):
    groups = []
    current, used, cost = [], 0, 0
    for item in plan["cases"]:
        n = len(item["expected"])
        size = len(_body(item))*2 + 8*n + 26
        if current and (used+n > ROWS-2 or cost+size > MAX_BODY):
            groups.append(current)
            current, used, cost = [], 0, 0
        current.append(item)
        used += n
        cost += size
    groups.append(current)
    return groups


def batches():
    plan = ram.manifest()
    groups = _groups(plan)
    variants = []
    for i, group in enumerate(groups, start=1):
        name = f"isa1-{i:02}"
        x, y = (group[0]["initial"][k] for k in ("v0", "v1"))
        control = [a ^ b for a, b in zip(x, y)]
        ids = [c["id"] for c in group]
        tag = list(struct.unpack("<16I", ram.challenge(plan["suite"], name, ram.digest(ids))))
        result = [tag]
        for case in group:
            if x != case["initial"]["v0"] or y != case["initial"]["v1"]:
                raise ValueError("ISA1 requires shared inputs")
            for reg in sorted(case["expected"]):
                vector = case["expected"][reg]
                if any(word in (0xcccccccc, POISON[j]) for j, word in enumerate(vector)):
                    raise ValueError("test vector matches an unwritten marker")
                result.append(vector)
        result.extend([control] * (ROWS-len(result)))
        if len(result) != ROWS or result[-1] != control:
            raise ValueError("invalid ISA1 row layout")
        variants.append(dict(id=name, suite=plan["suite"], cases=ids, tag=tag,
                             data=[x, y, tag, POISON], expected=result))
    return variants


def source(batch):
    """Emit only the finite public arithmetic corpus, never a user-supplied program."""
    spec = {c["id"]: c for c in ram.manifest()["cases"]}
    fixed = next(b for b in batches() if b["id"] == batch["id"])
    if batch != fixed:
        raise ValueError("not a fixed ISA1 variant")
    cases = [spec[k] for k in fixed["cases"]]
    lines = [
        "# SPDX-License-Identifier: AGPL-3.0-or-later",
        '"""Generated fixed arithmetic only. Preserve the surrounding ISA1 worker."""',
        "import struct", "",
        f"BATCH = {fixed['id']!r}", f"SUITE = {fixed['suite']!r}", f"CASES = {fixed['cases']!r}",
        "BASE = 2176", "OFFSET = 2432", "ROWS = 14", "GUARD = b'\\xa5' * 64",
        "DATA = b''.join(struct.pack('<16I', *row) for row in (",
        *[f"    {r}," for r in fixed["data"]], "))",
        "EXTRA = DATA + GUARD + b'\\xcc' * (64*ROWS) + GUARD",
        "assert len(DATA) == OFFSET-BASE and len(EXTRA) == 1280", "",
        "def expected():", "    return [", *[f"        {r}," for r in fixed["expected"]], "    ]", "",
        "def emit(a, ctrl):",
        "    a.label('arith')",
        "    a.mov32_r(ctrl + BASE, 0)",
        "    a.mov32_r(ctrl + OFFSET + 64, 1)",
        "    a.mov32_r(64, 's0')",
        "    a.nop(6)",
        "    for v in (0, 1, 10):",
        "        a.vlddw(0, v, mode='s0')",
        "    a.nop(6)",
        "    a.vstdw(10, 1, mode='s0')",
    ]
    used = 1
    for case in cases:
        regs = [int(v[1:]) for v in sorted(case["expected"])]
        lines += ["", f"    # {case['id']} at result row {1+used}",
                  f"    for v in {regs}:", "        a.vlddw(0, v)", "    a.nop(6)",
                  "    a.align(16)"]
        for packet in program.listing(_body(case)):
            words = ", ".join(f"0x{c:04x}" for c in packet["cells"])
            lines.append(f"    a.emit([{words}])  # {' || '.join(packet['slots'])}")
        lines += [f"    for v in {regs}:", "        a.vstdw(v, 1, mode='s0')"]
        used += len(regs)
    lines += ["", "    a.vxor(0, 1, 11)", "    a.nop(6)",
              f"    for _ in range({ROWS-used}):", "        a.vstdw(11, 1, mode='s0')",
              "    a.vlbf(1, 'vps0')", "    a.nop(6)", "    a.label('arith_end')"]
    return "\n".join(lines) + "\n"


def write_copies(destination):
    """Create a fresh directory, with no in-place replacement option."""
    path = Path(destination)
    path.mkdir(parents=True, exist_ok=False)
    files = []
    for batch in batches():
        folder = path / batch["id"]
        folder.mkdir()
        data = source(batch).encode("utf-8")
        (folder / "arith.py").write_bytes(data)
        files.append(dict(id=batch["id"], cases=batch["cases"], sha256=sha256(data).hexdigest()))
    return files
