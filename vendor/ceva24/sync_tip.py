# SPDX-License-Identifier: AGPL-3.0-or-later
"""CEVA sync-tip detector for 1,920-sample combined IQ8 blocks.

Offline generator. One bit per 16 samples, buffered in 16 32-bit lanes.
Leave windows 0 and 119 disabled so a discontinuity cannot contribute an
unknown history value. The last eight lanes intentionally overlap the first
eight across ten windows. Both copies must agree before packing the mask.
"""
import math
import struct

from native import ca

N = 1920
SCORE = 4485


def coefficients(pal=False):
    # A*conj(2B) with IQ aligned left by eight bits and vps0=0 gives
    # floor((I*c - Q*s)/128), floor((I*s + Q*c)/128).
    frequency = 63/320 if pal else 49/256
    table = bytearray()
    for k in range(24):
        phase = math.tau * frequency * k
        table += struct.pack("<hh", 2*round(512*math.cos(phase)), -2*round(512*math.sin(phase))) * 16
    for word in (SCORE, 0x0000ffff, 0xff00ff00):
        table += struct.pack("<I", word) * 16
    return bytes(table)


def emit(a, iq, coeff, result):
    """Emit inline after MRC and before channel processing.

    Requires 64-byte s0, initialized vector units and vps0=1. Clobbers
    r0..r5, s1..2, a3, a6, predicates, loop state and all vector registers.
    Leaves a2 (the validated mode), s0 and the input block unchanged.
    """
    # Eight passes. For pass x the two units process windows [1+8x,8+8x]
    # and [55+8x,62+8x]. Each transposed row consumes two words. Only
    # their 8 bytes matter, the other 24 bytes stay inside private DMEM.
    assert not ((iq | coeff | result) & 63)
    spans = sorted([(iq, iq+2*N+32), (coeff, coeff+27*64), (result, result+64)])
    assert spans[0][0] >= 0x20000 and spans[-1][1] <= 0x2c000
    assert all(left[1] <= right[0] for left, right in zip(spans, spans[1:]))
    a.label("sync_tip")
    a.mov32_r(iq+16, 0)
    a.mov32_r(iq+55*32-16, 1)
    a.mov32_r(32, "s1")
    a.mov32_r(8-7*32, "s2")
    a.mov32_r(coeff+25*64, 4)
    a.mov32_r(result, 5)
    a.mov32_d(5, 3)
    a.vxor(0, 0, 0)
    a.vlddw(4, 12, mode="s0")
    a.vlddw(4, 13, mode="s0")
    a.vstdw(0, 5)
    a.mov32_r(-8, 4)
    a.vmovi(16, 3)
    a.vmovi(1, 2)
    a.mov32_r(coeff, 2)
    a.vxor(5, 5, 5)
    a.vmovi(-16, 0)
    a.vmovi(8, 1)

    a.label("tip_batch")
    a.mov_lci0(3)
    a.vlbf(0, "vps0")
    # Seed six zeros in three packets using the two butterfly outputs.
    a.vaddsub16(5, 5, 8, 6)
    a.vaddsub16(5, 5, 7, 11)
    a.vaddsub16(5, 5, 14, 15)
    a.vxor(10, 10, 10)
    a.bkrep("tip_sum")

    # Gather both halves while VB folds the preceding group, consuming
    # each value before the corresponding pair of row loads overwrites it.
    # v6, v8, v10 hold P01, P2, P3 and v5, v11, v7 hold T01, T2, T3.
    final = {0: ca.enc_vb_alu("vadd32", 8, 6, 6),
             3: ca.enc_vb_alu("vadd16", 11, 5, 8),
             4: ca.enc_vb_alu("vadd32", 10, 6, 10),
             6: ca.enc_vb_alu("vadd16", 8, 7, 11)}
    for row in range(8):
        step = "s2" if row == 7 else "s1"
        op = [final[row]] if row in final else []
        a.pkt(*op, ca.enc_vlddw(0, row, mode=step, unit=0, vu=0),
              ca.enc_vlddw(1, row, mode=step, unit=1, vu=1))
    a.vtransdw(0, 1, 2, 3, 0, 8, 9, 0)
    a.vtransdw(4, 5, 6, 7, 0, 8, 9, 1)
    a.vadd32(15, 10, 15)
    a.vadd16(14, 11, 14)

    # X packs [I0, Q0, I1, Q1] from low to high. Form A=(I0,I1)
    # and B=(Q0,Q1), both left-aligned by 8 in signed halfwords.
    # In vps0 mode 0 a squared norm shifts by 16. Squaring an
    # aligned pair gives exact power even at -128, -128 (0x8000).
    # Keep these unsigned contributions in 32-bit accumulators.
    # D=(A >> 16) XOR B. Swap I1 with Q0 using the low half of D.
    alu, mul, load = ca.enc_vb_alu, ca.enc_va_vmpyxp_conj, ca.enc_vlddw
    a.vshiftw(8, 1, 0)
    a.vand(13, 8, 1)
    a.vshiftw(9, 1, 2)
    a.vshift(0, 0, 4, logical=True)
    a.vand(13, 9, 3)
    a.pkt(ca.enc_vb_vshift(2, 0, 5, logical=True), load(2, 8, mode="s0"))
    a.pkt(alu("vxor", 4, 1, 4), load(2, 9, mode="s0"))
    a.pkt(mul(0, 0, 6), load(2, 11, mode="s0"))
    a.pkt(mul(1, 1, 7), ca.enc_vb_vshift(4, 3, 10, logical=True))
    a.vand(12, 4, 4)
    a.vxor(5, 3, 5)
    a.vxor(10, 0, 0)
    a.vxor(1, 4, 1)
    a.pkt(mul(0, 8, 4), ca.enc_vb_vshift(5, 3, 10, logical=True))
    a.pkt(mul(1, 9, 9), alu("vand", 12, 5, 5), load(2, 0, mode="s0"))
    a.pkt(mul(2, 2, 8), alu("vadd32", 6, 7, 6))
    a.vxor(10, 2, 2)
    a.pkt(mul(3, 3, 10), alu("vxor", 3, 5, 1))
    a.vmpyxp_conj(2, 11, 11)
    a.label("tip_sum")
    a.pkt(mul(1, 0, 7), alu("vadd16", 9, 4, 5))
    a.nop(2)

    # Six gathers advanced each pointer by 48. Use two bounded private
    # reads to advance the remaining 208 bytes while draining the sums.
    a.vadd32(8, 6, 6)
    a.vlddw(0, 0, imm=208)
    a.vadd16(11, 5, 8)
    a.vadd32(10, 6, 10)
    a.vmovi(-5, 0)
    a.vadd16(8, 7, 11)
    a.vadd32(15, 10, 15)
    a.vlbf(1, "vps0")
    a.vadd16(14, 11, 14)
    a.vlddw(1, 7, imm=208)
    a.pkt(ca.enc_vb_vshift(15, 0, 1, logical=True), load(2, 2))
    a.pkt(ca.enc_vb_vmovi(-31, 1), load(5, 3))
    # The butterfly makes (R+S, S-R). Its squared length is twice
    # R^2+S^2, so the existing Q15 multiply truncates exactly as Q14
    # would on (R,S). Each component is bounded by sqrt(2) times
    # 24*(sqrt(2)*513 + sqrt(2)) < 24,673. The squared norm after
    # the shift is below 18,600. Restore vps0=1 before the scoring products.
    a.vswasw(14, 14, 0, 8)
    a.adds_r(4, 1, 4)
    a.vshift(3, 2, 3)
    a.vmpyxp_conj(1, 2, 4)
    a.vmpyxp_conj(0, 0, 9)
    # Prepare next pass while waiting for the score. Count -8 up to 0.
    a.vxor(5, 5, 5)
    a.mov32_r(coeff, 2)
    a.vmovi(-16, 0)
    a.cmpzs(4, "prs0", neq=True)
    a.vsub32(4, 9, 0)
    a.nop(2)
    a.vshift(0, 1, 0)
    a.vmovi(8, 1)
    a.nop(1)
    a.vsub32(3, 0, 3)
    a.nop(3)
    a.vstdw(3, 5)
    a.br("tip_batch", cc="prs0")
    a.nop(2)
    a.label("tip_seal")
    a.vmovi(8, 0)
    a.vmovi(16, 1)
    a.nop(2)
    # Use the unused 24 bits of each result word to check all decisions
    # in transit to the CP. Vector 13 still contains 0xff00ff00. Triples
    # of flipped bits cannot turn one valid lane into another.
    a.vshift(3, 0, 4, logical=True)
    a.nop(3)
    a.vxor(4, 3, 5)
    a.nop(3)
    a.vshift(5, 1, 6, logical=True)
    a.nop(3)
    a.vxor(5, 6, 3)
    a.nop(3)
    a.vxor(3, 13, 3)
    a.nop(3)
    a.vstdw(3, 5)
    a.label("tip_done")


def unpack(words):
    """Return 120 decisions in scan order. Two end windows are bypassed."""
    if len(words) != 64:
        raise ValueError("Expected a full 16-lane decision vector")
    lanes = struct.unpack("<16I", words)
    if any(v != ((v & 255)*0x01010101 ^ 0xff00ff00) for v in lanes):
        raise ValueError("Inconsistent decision lane copies")
    out = [None] * 120
    out[0] = out[-1] = 0
    for lane, v in enumerate(lanes):
        for j in range(8):
            idx = (55 if lane >= 8 else 1) + 8*j + lane%8
            b = (v >> (7-j)) & 1
            if out[idx] is not None and out[idx] != b:
                raise ValueError("Mismatched overlapping sync windows")
            out[idx] = b
    return bytes(out)
