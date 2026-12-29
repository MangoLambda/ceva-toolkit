# SPDX-License-Identifier: AGPL-3.0-or-later
"""N3 vectoring CORDIC. All 32 halfword lanes are independent."""
import struct
from native import ca


# atan(2^-k), k=1..8, rounded in turns of 65536. Start with the angle
# for all-positive rotations. Each negative rotation subtracts twice
# its angle, so conditional negation takes just a mask and a subtract.
ANGLES = (4836, 2555, 1297, 651, 326, 163, 81, 41)
TABLE = b"".join(struct.pack("<H", n) * 32 for n in (8192 + sum(ANGLES), *(2*x for x in ANGLES)))


def threshold(a):
    a.mov32_d(0x00800080, 0)
    a.nop(5)
    a.vmova_a0_vc0()
    a.vmovi(-15, 1)
    a.nop(2)
    a.vfill(0, 5)


def prime_phase(a, table, *, streamed=False):
    """Keep the threshold, initial angle and three rotations across groups."""
    a.mov32_r(table, 7)
    threshold(a)
    if streamed:
        a.vmovi(-2, 0)
        a.vmovi(-1, 3)
        a.vmovi(6, 2)
        a.vlddw(7, 12, mode="s0")
        a.vshiftw(5, 0, 9)
        return
    a.vmovi(-1, 3)
    a.vmovi(6, 2)
    for v in range(12, 16):
        a.vlddw(7, v, mode="s0")


def emit_phase(a, table, *, primed=False, loop_end=None, powers=None):
    if powers is not None:
        assert primed and loop_end
        return streamed(a, table, loop_end, powers)
    return standalone(a, table, primed=primed, loop_end=loop_end)


def standalone(a, table, *, primed=False, loop_end=None):
    """v0=I, v1=Q, |component| <= 21899. Result v2 = 32 unsigned phase bytes in halfwords.

    Clobbers v0..11, vc0..3 and r7. Requires s0=64. Pass primed=True
    after prime_phase to reuse v5, v12..15 and vc1..3, otherwise a0 is
    also scratch. The caller owns the outer loop and result packing.
    With loop_end, carry the last angle across each group boundary.
    The first v2 must be zero and vc0 must be -8. The last v2 needs
    the same logical shift and store once the loop exits.
    """
    if loop_end is not None:
        assert primed
        a.vshiftw(2, 0, 2, logical=True)
    else:
        a.mov32_r(table + (256 if primed else 0), 7)
    if not primed:
        threshold(a)
        a.vlddw(7, 2, mode="s0")
        a.vmovi(-1, 3)
        a.vmovi(6, 2)
    a.vmovi(-2, 0)
    # Fold into the positive quadrant about the same half-sample origin
    # as iqp_cell_phase. Save the quadrant and direction for the last step.
    a.vshiftw(0, 1, 3)
    if loop_end is not None:
        a.pkt(ca.enc_vb_vshiftw(1, 1, 4), ca.enc_vstdw(2, 2, mode="s0"))
    else:
        a.vshiftw(1, 1, 4)
    a.vshiftw(5, 0, 6)
    a.vxor(0, 3, 0)
    a.vxor(1, 4, 1)
    # Use (64*u + 32) for small vectors, else u/2. The CORDIC
    # gain is below 1.647, leaving room for a full-scale diagonal.
    a.vsub16(0, 5, 10)
    a.vsub16(1, 5, 11)
    a.vshiftw(0, 2, 8)
    a.vshiftw(1, 2, 9)
    a.vand(10, 11, 7)
    a.vshiftw(0, 3, 0)
    a.vshiftw(1, 3, 1)
    a.vshiftw(7, 1, 7)
    a.vadd16(8, 6, 8)
    a.vadd16(9, 6, 9)
    a.vxor(4, 3, 4)
    a.vxor(8, 0, 8)
    a.vxor(9, 1, 9)
    a.vand(8, 7, 8)
    a.vand(9, 7, 9)
    a.vmovi(15, 0)
    a.vxor(8, 0, 0)
    a.vxor(9, 1, 1)
    a.vshiftw(3, 0, 3)
    a.vaddsub16(1, 0, 0, 1)
    # On N3 the difference must be visible to the first sign shift.
    # Two intervening packets pass strict simulation but read the old
    # nonnegative Y on silicon. Preserve four, including the optional load.
    if primed:
        # Use the first sign guard to prime rotations two and three.
        # Restore vc2 before the next group uses it for normalization.
        a.vmovi(-2, 0)
        a.vsub16(3, 4, 3)
        a.vmovi(-3, 2)
        a.nop(1)
    else:
        a.vmovi(-1, 0)
        a.vsub16(3, 4, 3)
        a.nop(1)
    # Read angles as regular vector constants. Scheduling immediate
    # shifts avoids a scalar-to-vector dependency in each rotation.
    for k in range(1, len(ANGLES)+1):
        # Reuse v10 after folding. The angle load and the sign shift have
        # independent operands and issue on LS0 and VB in the same packet.
        # Keep the four intervening packets after the initial fold on N3.
        if k == len(ANGLES):
            # v11 holds the signed final step. Apply the reflections
            # and bias to the penultimate angle while its mask matures.
            a.vsub16(11, 4, 11)
            a.vshiftw(1, 1, 6)
            a.vadd16(3, 5, 3)
            a.vxor(2, 4, 2)
            a.vand(11, 6, 6)
            a.vadd16(2, 3, 2)
            if loop_end is not None:
                # prime_phase positioned r7 for the first group.
                a.mov32_r(table + 256, 7)
                a.vmovi(6, 2)
                a.label(loop_end)
            elif primed:
                a.vmovi(6, 2)
                a.nop(1)
            else:
                a.nop(2)
            a.vsub16(2, 6, 2)
            break
        angle = 12+k if primed and k <= 3 else 10
        if angle == 10 and k > 1:
            a.pkt(ca.enc_vb_vshiftw(1, 1, 6), ca.enc_vlddw(7, 10, mode="s0"))
        else:
            if angle == 10:
                a.vlddw(7, 10, mode="s0")
            a.vshiftw(1, 1, 6)
        if primed and k <= 2:
            # Reuse vc3 = -1, then vc0 = -2. vc2 already holds the
            # third shift. Keep at least three packets from each
            # shift to its XOR and from the final Y to the next sign.
            vc = 3 if k == 1 else 0
            a.vshiftw(1, vc, 7)
            a.vshiftw(0, vc, 8)
            a.vadd16(1, 6, 1)
            a.vsub16(0, 6, 0)
            a.vxor(8, 6, 8)
            a.vxor(7, 6, 7)
            a.vand(angle, 6, 6)
            a.vsub16(1, 8, 1)
            a.vadd16(0, 7, 0)
            a.vsub16(12 if k == 1 else 2, 6, 2)
            continue
        update_x = k < len(ANGLES)-1
        if update_x:
            vc = 2 if primed and k == 3 else 0
            a.vshiftw(1, vc, 7)
            a.vshiftw(0, vc, 8)
        else:
            a.pkt(ca.enc_vb_vshiftw(0, 0, 8), ca.enc_vlddw(7, 11, mode="s0"))
        a.vmovi(-k-1, 0)
        a.vadd16(1, 6, 1)
        a.vxor(8, 6, 8)
        if update_x:
            a.vsub16(0, 6, 0)
            a.vxor(7, 6, 7)
        a.vand(angle, 6, 6)
        if not update_x:
            a.vxor(11, 4, 11)
        a.vsub16(1, 8, 1)
        if update_x:
            a.vadd16(0, 7, 0)
        a.vsub16(12 if primed and k == 1 else 2, 6, 2)
    if loop_end is not None:
        return
    a.nop(2)
    # The logical shift clears the unused high bytes.
    a.vshiftw(2, 0, 2, logical=True)
    a.nop(2)


# Worker path. The stand-alone entry above retains the old caller's scratch ABI.
def streamed(a, table, end, powers):
    """v0,v1 hold the next input pair. r3 points to Q15 C1,C3 on entry.
    v2 carries the previous result, initially zero. vc3 stays at -1.
    """
    mul, shift, alu = ca.enc_va_vmpyxp, ca.enc_vb_vshiftw, ca.enc_vb_alu
    def load(reg, ptr=7):
        return ca.enc_vlddw(ptr, reg, mode="s0")

    a.pkt(shift(2, 0, 2, logical=True), load(10, 3))
    a.pkt(shift(0, 1, 3), load(13))
    a.pkt(shift(1, 1, 4), load(14))
    a.vstdw(2, 2, mode="s0")
    a.pkt(alu("vxor", 0, 3, 0), load(15))
    a.vxor(1, 4, 1)
    a.vsub16(0, 5, 2)
    a.vsub16(1, 5, 11)
    # C1 scales both large components. In the same two packets VB
    # computes the other axis's small-vector alternative.
    a.pkt(mul(0, 10, 7), shift(1, 2, 6))
    a.pkt(mul(1, 10, 1), shift(0, 2, 8))
    a.vand(2, 11, 0)
    a.pkt(mul(10, 10, 2), alu("vadd16", 9, 6, 6))  # C2
    a.vadd16(9, 8, 8)
    a.pkt(shift(0, 1, 0), load(11, 3))             # C3
    a.vxor(6, 1, 6)
    a.vxor(8, 7, 8)
    a.vand(6, 0, 6)
    a.vand(8, 0, 8)
    a.vxor(4, 3, 4)
    a.vxor(6, 1, 1)
    a.vxor(8, 7, 0)
    a.vmovi(15, 0)
    a.vaddsub16(1, 0, 0, 1)
    a.mov32_r(powers, 3)
    a.vshiftw(3, 0, 3)
    a.vmovi(-3, 2)
    a.vmovi(-2, 0)

    # Pipeline the angle correction across rotation boundaries. Keep the
    # masked angle in its original register until the next subtraction.
    for k in range(1, 7):
        angle = 12+k if k <= 3 else (14 if k % 2 == 0 else 15)
        prev = 12+k-1 if k <= 4 else (14 if k % 2 else 15)
        coeff = (10, 2, 11, 10, 2, 11)[k-1]
        sign = shift(1, 1, 6)
        if k == 1:
            # Both consumers at least five packets after the dual fold.
            a.pkt(sign)
            a.pkt(mul(1, coeff, 7), shift(0, 3, 8))
            a.vsub16(3, 4, 3)
        else:
            if k == 2:
                a.pkt(mul(2, 2, 10), sign)         # C4
            elif k == 3:
                a.pkt(sign)
            else:
                a.pkt(sign, load(angle))
            a.pkt(mul(1, coeff, 7), shift(0, 2 if k == 3 else 0, 8))
            a.vsub16(12 if k == 2 else 13, prev, 13)
        if k == 2:
            a.pkt(mul(2, 11, 2), alu("vsub16", 0, 6, 0))   # C5
        elif k == 3:
            a.pkt(mul(11, 11, 11), alu("vsub16", 0, 6, 0)) # C6
        else:
            a.vsub16(0, 6, 0)
        a.vadd16(1, 6, 1)
        a.vxor(8, 6, 8)
        a.vxor(7, 6, 7)
        a.vsub16(1, 8, 1)
        a.vadd16(0, 7, 0)
        if k >= 3:
            a.vmovi(-k-1, 0)
        a.vand(angle, 6, angle)

    # Only Y is needed after turn seven. Fold both reflections into
    # the angle and signed final correction as in the scalar reference.
    a.pkt(shift(1, 1, 6), load(15))
    a.pkt(shift(0, 0, 8), load(11))
    a.vsub16(13, 14, 13)
    a.vmovi(-8, 0)
    a.vadd16(1, 6, 1)
    a.vxor(8, 6, 8)
    a.vand(15, 6, 6)
    a.vxor(11, 4, 11)
    a.vsub16(1, 8, 1)
    a.vsub16(13, 6, 13)
    a.vsub16(11, 4, 11)
    a.vshiftw(1, 1, 6)
    a.pkt(alu("vadd16", 3, 5, 3), load(0, 0))
    a.pkt(alu("vxor", 13, 4, 2), load(1, 1))
    a.vand(11, 6, 6)
    a.vadd16(2, 3, 2)
    a.mov32_r(table + 64, 7)
    a.vmovi(6, 2)
    a.label(end)
    a.vsub16(2, 6, 2)
