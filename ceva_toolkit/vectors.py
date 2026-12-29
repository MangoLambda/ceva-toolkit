# SPDX-License-Identifier: AGPL-3.0-or-later
"""Deterministic arithmetic fixtures for the Sparrow2 conformance suite.

The scalar oracles below deliberately have no dependencies on the assembler,
instruction catalog, simulator or previously observed device outputs.
"""
from __future__ import annotations

import operator
import struct


# Each row is (real A, imaginary A, real B, imaginary B). The two vector
# units see distinct rows. Include wrap, carry, zero, ties and signed extrema.
_LANES = (
    (-32768, -32768, -32768, -32768),
    (32767, -32768, -32768, 32767),
    (-1, 1, 1, 0),
    (0, 0, 0, 0),
    (16384, -8192, 1, 1),
    (1, -3, -7, 19),
    (32767, 32767, 1, 1),
    (12345, -23456, 31415, -27182),
    (-32767, 32766, 16384, -8192),
    (3, -5, -11, 23),
    (-1, -1, 1, 0),
    (0, 1, 1, 0),
    (32767, 0, 32767, 0),
    (1023, -1025, -511, 513),
    (-32768, 0, 1, 0),
    (-31667, 1987, 19999, -16385),
)

# Numeric modes from the OpenOFDM model. Treat the mapping as a hypothesis
# for this target. Independent constants make backend changes observable.
_PRODUCT_SHIFTS = {
    0: 16, 1: 15, 2: 15, 3: 14, 4: 13, 5: 12,
    8: 11, 9: 10, 10: 9, 11: 8, 12: 7, 13: 6, 14: 5, 15: 4,
}

_MODES = (
    'enc_vlbf(15, "vsatmod")', 'enc_vlbf(0, "vrndx")',
    'enc_vlbf(0, "vrndv")', 'enc_vlbf(3, "vmsn0")',
)
_WAIT = ("nop",) * 6


def _pack(lo, hi):
    return (lo % 65536) + (hi % 65536) * 65536


def _parts(word):
    return struct.unpack("<hh", word.to_bytes(4, "little"))


_A = tuple(_pack(a, b) for a, b, _, _ in _LANES)
_B = tuple(_pack(c, d) for _, _, c, d in _LANES)


def _product(x, y, mode, conjugate):
    divisor = 2 ** _PRODUCT_SHIFTS[mode]
    result = []
    for u, v in zip(x, y, strict=True):
        a, b = _parts(u)
        c, d = _parts(v)
        if conjugate:
            d = -d
        # Keep both products at full precision through the add/subtract.
        result.append(_pack((a*c - b*d) // divisor, (a*d + b*c) // divisor))
    return result


def _binary(name, x, y):
    op = {"vadd16": operator.add, "vsub16": operator.sub,
          "vadd32": operator.add, "vsub32": operator.sub,
          "vxor": operator.xor, "vand": operator.and_}[name]
    if name.endswith("16"):
        return [_pack(*(op(a, b) for a, b in zip(_parts(u), _parts(v))))
                for u, v in zip(x, y, strict=True)]
    return [op(u, v) % (2**32) for u, v in zip(x, y, strict=True)]


def _butterfly(x, y):
    # x - j*y, x + j*y. Multiplication by j rotates (-imag, real).
    rotated = [_pack(-im, re) for re, im in map(_parts, y)]
    return _binary("vsub16", x, rotated), _binary("vadd16", x, rotated)


def _shift(x, width, amount, logical):
    def lane(value):
        if amount >= 0:
            return value * (2**amount) % (2**width)
        if logical:
            value %= 2**width
        return (value // 2**(-amount)) % (2**width)

    if width == 16:
        return [_pack(lane(lo), lane(hi)) for lo, hi in map(_parts, x)]
    return [lane(int.from_bytes(w.to_bytes(4, "little"), "little", signed=True)) for w in x]


def _mode(mode):
    return (f'enc_vlbf({mode}, "vps0")', *_WAIT)


def _case(name, instruction, kind, body, outputs, **metadata):
    initial = {"v0": list(_A), "v1": list(_B)}
    expected = {}
    for number, values in enumerate(outputs, start=2):
        register = f"v{number}"
        # Every output has a unique per-lane poison. Never accept an untouched
        # lane merely because the correct answer is zero.
        poison = [0xd00d0000 | (number << 8) | i for i in range(16)]
        if any(a == b for a, b in zip(poison, values, strict=True)):
            raise ValueError(f"{name}: poison collides with expected {register}")
        initial[register] = poison
        expected[register] = list(values)
    return {
        "id": name, "instruction": instruction, "kind": kind,
        "source": "\n".join((*_MODES, *body, *_WAIT, "halt", "")),
        "fixture": {"registers": initial, "expect": expected},
        "metadata": metadata,
    }


def _arithmetic():
    for name in ("vadd16", "vsub16", "vadd32", "vsub32", "vxor", "vand"):
        yield _case(name, "VB." + name, "arithmetic", [*_WAIT, f'enc_vb_alu("{name}", 0, 1, 2)'],
                    [_binary(name, _A, _B)])
    yield _case("vaddsub16", "VB.vaddsub16", "arithmetic", [*_WAIT, "enc_vb_vaddsub16(0, 1, 2, 3)"],
                [_binary("vadd16", _A, _B), _binary("vsub16", _A, _B)])
    yield _case("vswasw", "VB.vswasw", "arithmetic", [*_WAIT, "enc_vb_vswasw(0, 1, 2, 3)"],
                _butterfly(_A, _B))
    for name, width in (("vshiftw", 16), ("vshift", 32)):
        for amount, logical in ((-1, False), (-1, True), (1-width, False),
                                (1-width, True), (0, False), (3, True)):
            direction = "left" if amount >= 0 else "right"
            suffix = "lg" if logical else "ar"
            body = [f"enc_vb_vmovi({amount}, 0)", *_WAIT,
                    f"enc_vb_{name}(0, 0, 2, logical={logical})"]
            yield _case(f"{name}-{suffix}-{direction}{abs(amount)}", "VB." + name,
                        "arithmetic", body, [_shift(_A, width, amount, logical)],
                        width=width, amount=amount, logical=logical)


def _multipliers():
    for mode, shift in _PRODUCT_SHIFTS.items():
        for conj in (True, False):
            body = [*_mode(mode), f"enc_va_vmpyxp(0, 1, 2, conj={conj})"]
            name = f"vmpyxp-m{mode}-" + ("conj" if conj else "plain")
            yield _case(name, "VA.vmpyxp", "mode", body, [_product(_A, _B, mode, conj)],
                        vps0=mode, right_shift=shift, conjugate=conj)
    for sequence in ([1, 0, 1], [1, 5, 2]):
        body, results = [], []
        for i, mode in enumerate(sequence):
            if i:
                body.extend(_WAIT)
            body.extend(_mode(mode))
            body.append(f"enc_va_vmpyxp(0, 1, {2+i}, conj=True)")
            results.append(_product(_A, _B, mode, True))
        yield _case("transition-" + "-".join(map(str, sequence)), "VA.vmpyxp", "mode",
                    body, results, sequence=sequence, conjugate=True)


def _schedules():
    product = _product(_A, _B, 1, True)
    add = _binary("vadd16", _A, _B)
    xor = _binary("vxor", _A, _B)
    sub = _binary("vsub16", _A, _B)
    mul_src = "enc_va_vmpyxp(0, 1, 2, conj=True)"
    paths = (
        ("va-vb", "VA.vmpyxp", "VB.vxor", 5, mul_src, 'enc_vb_alu("vxor", 2, 1, 3)',
         [product, _binary("vxor", product, _B)]),
        ("vb-va", "VB.vadd16", "VA.vmpyxp", 3, 'enc_vb_alu("vadd16", 0, 1, 2)',
         "enc_va_vmpyxp(2, 1, 3, conj=True)", [add, _product(add, _B, 1, True)]),
        ("xor-add", "VB.vxor", "VB.vadd16", 2, 'enc_vb_alu("vxor", 0, 1, 2)',
         'enc_vb_alu("vadd16", 2, 1, 3)', [xor, _binary("vadd16", xor, _B)]),
        ("addsub-butterfly", "VB.vaddsub16", "VB.vswasw", 4,
         "enc_vb_vaddsub16(0, 1, 2, 3)", "enc_vb_vswasw(2, 3, 4, 5)",
         [add, sub, *_butterfly(add, sub)]),
    )
    for label, producer, consumer, minimum, first, second, results in paths:
        for distance in (minimum, minimum + 1):
            # Align the producer at cell 5 to avoid hidden layout NOPs
            # between the dependent operations. Tests check issued distances.
            body = [*_mode(1), *(["nop"] * 5), first, *(["nop"] * (distance-1)), second]
            yield _case(f"{label}-d{distance}", producer, "schedule", body, results,
                        producer=producer, consumer=consumer, distance=distance,
                        model_minimum=minimum, parallel=False)

    yield _case("pair-add", "VA.vmpyxp", "schedule",
                [*_mode(1), mul_src + ' || enc_vb_alu("vadd16", 0, 1, 3)'],
                [product, add], sibling="VB.vadd16", parallel=True)
    yield _case("pair-shift", "VA.vmpyxp", "schedule",
                [*_mode(1), "enc_vb_vmovi(-3, 0)", *_WAIT,
                 mul_src + " || enc_vb_vshiftw(0, 0, 3)"],
                [product, _shift(_A, 16, -3, False)], sibling="VB.vshiftw", parallel=True)


def cases() -> list[dict]:
    """Return fresh JSON-compatible fixtures in deterministic public order."""
    return [*_arithmetic(), *_multipliers(), *_schedules()]
