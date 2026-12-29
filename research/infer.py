# SPDX-License-Identifier: AGPL-3.0-or-later
"""Infer Sparrow2 multiplier behavior from archived hardware examples, offline."""
import itertools
import json
import re
from common import SDK, ca as asm, cevax


def example(name):
    text = (SDK/"examples/vector"/(name + ".s")).read_text(encoding="utf8")
    def values(key):
        line = next(x for x in text.splitlines() if x.startswith("// "+key+":"))
        return [int(x, 0) for x in line.split("=")[1].split(",")]
    return text, values("input"), values("expect")


def lanes(words, signed=True):
    for word in words:
        for x in (word & 65535, word >> 16):
            yield x - 65536 if signed and x >= 32768 else x


def real():
    # Infer start offsets and signedness independently of the mnemonic.
    rows = []
    for name in ("vec_mpy", "vec_mpy_lanes"):
        text, mem, expected = example(name)
        line = next(x for x in text.splitlines() if x.startswith("VA.")).split("//")[0].strip()
        cells = list(cevax.encode(line))
        offset = int(re.search(r"SC.mov #(0x\w+),r1", text)[1], 16)
        b = (offset - 0x63100)//4
        fits = []
        for sa, sb in itertools.product((True, False), repeat=2):
            x, y = list(lanes(mem[:8], sa)), list(lanes(mem[b:b+8], sb))
            for i, j in itertools.product(range(9), repeat=2):
                result = [x[i+k]*y[j+k] & 0xffffffff for k in range(8)]
                if result*2 == expected:
                    fits.append([i, j, sa, sb])
        assert fits
        rows.append(dict(example=name, cells=cells, fits=fits))
    assert rows[0]["cells"] == asm.enc_va_vmpy_vi1_vi2_vi4()
    assert rows[1]["cells"] == asm.enc_va_vmpy_vi1_vi2_vi4(2, True)
    return rows


def scale():
    observed = {}
    for name in ("vec_cmpy_scale", "vec_cmpy_conj", "vec_vps_scan"):
        text, mem, expected = example(name)
        modes = re.findall(r"^VB.vlbf #(0x\w+),vps0", text, re.M)
        assert len(expected) == 16*len(modes)
        for n, mode in enumerate(modes):
            pair = (mem, expected[n*16:n*16+16])
            assert observed.setdefault(int(mode, 0), pair) == pair
    assert set(observed) == set(range(17))
    result = {}
    for mode, (mem, out) in sorted(observed.items()):
        x, y = list(lanes(mem[:8])), list(lanes(mem[8:]))
        fits = []
        for conj, shift, rounding in itertools.product((True, False), range(-15, 32),
                                                       ("floor", "nearest_up", "truncate")):
            def quant(v):
                if shift <= 0:
                    return (v << -shift) & 65535
                if rounding == "nearest_up":
                    v += 1 << (shift-1)
                if rounding == "truncate" and v < 0:
                    v += (1 << shift)-1
                return (v >> shift) & 65535
            words = []
            for k in range(0, 16, 2):
                a, b, c, d = x[k], x[k+1], y[k], y[k+1]
                if conj:
                    d = -d
                words.append(quant(a*c-b*d) | (quant(a*d+b*c) << 16))
            if words*2 == out:
                fits.append([conj, shift, rounding])
        ref = asm.VPS0_SHIFT_TABLE[mode]
        if ref is not None:
            assert [True, ref, "floor"] in fits
        else:
            assert not any(out)
        result[mode] = dict(zero=not any(out), fits=fits)
    return result


if __name__ == "__main__":
    print(json.dumps({"real": real(), "scale": scale()}, indent=2))
