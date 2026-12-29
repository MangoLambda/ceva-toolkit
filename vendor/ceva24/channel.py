# SPDX-License-Identifier: AGPL-3.0-or-later
"""Optional seven-tap low pass and FM discriminator after MRC in private DMEM."""
import struct
import sync_tip
from native import ca
from phase import emit_phase, prime_phase, TABLE

# Reuse the input window after the last antenna multiply. Guard each plane
# with a full vector. Keep history outside the incoming raw transfers.
I, Q, FI, FQ, AZ, OUT = (0x20040, 0x21040, 0x22000, 0x23000, 0x24000, 0x24fc0)
FILTERED, IQ, UNFILTERED = 0, 1, 2
TAPS = (25541, 5712, -2756, 657)
_FILTER = TABLE + b"".join(struct.pack("<I", x & 65535) * 16 for x in TAPS) + struct.pack("<HH", 2, 2) * 16
# The simulator starts both planes with zero history.
HISTORY = 1152 + len(_FILTER)
TIP_CONST = HISTORY + 128


def constants(*, pal=False):
    """Select one detector table per simulated image, with identical DMEM offsets."""
    table = sync_tip.coefficients(pal)
    assert TIP_CONST + len(table) == 3904
    # Pure real Q15 multipliers, with zero imaginary components.
    table += b"".join(struct.pack("<I", c)*16 for c in (16384, 4096))
    assert TIP_CONST + len(table) <= 4096 - 64
    return _FILTER + bytes(128) + table


def emit_fir(a, src, limit, dest, n, end):
    # Each guard consumes 128 private bytes before the destination. The
    # first two stores are zero, followed by exactly sixty filtered vectors.
    assert n == 1920 and n % 64 == 0
    assert src + 2*n + 64 <= limit
    assert Q + 2*n + 64 <= FI - 128 and FI + 2*n <= FQ - 128
    for r in range(4):
        a.mov32_r(src-12+4*r, r)
    a.mov32_r(dest-128, 4)
    a.label("fir_plane")
    a.mov32_d(n // 64 - 1, 3)
    # Before the first group, use zeros for the rolling sum and seed
    # the aligned sum with -2 to cancel the rounding bias in v12.
    a.vxor(7, 7, 7)
    for r,v in ((0,14), (3,3), (2,2), (1,1)):
        a.vlddw(r,v,mode="s0")
    a.vsub16(7,12,0)
    a.vxor(4,4,4)
    a.mov_lci0(3)
    a.vxor(5,5,5)
    a.vxor(13,13,13)
    a.vxor(15,15,15)
    a.nop(1)
    # For adjacent output halfwords, let w0..w3 be four aligned
    # vectors, each one word ahead of its predecessor. Compute
    #   L = t0*w1 + t2*(w0+w2)       H = t0*w2 + t2*(w1+w3)
    #   T = t1*(w1+w2) + t3*(w0+w3) + 2
    #   result = T + ((L >> 16) ^ (H << 16)).
    # The products keep the original individual Q15 floor. Only the
    # halfword selection moves after their sum. Two extra multiplies
    # in otherwise idle VA slots replace a second shift/shift/XOR.
    # v3,v1,v14,v2 receive the next w3,w1,w0,w2. Each loop writes
    # the result from two groups earlier, starting with both guards.
    add, mul = ca.enc_vb_alu, ca.enc_va_vmpyxp_conj
    def load(r,v):
        return ca.enc_vlddw(r,v,mode="s0")
    a.bkrep(end)
    for last in (False, True):
        a.vadd16(1,3,6)
        a.pkt(add("vadd16",5,4,5),ca.enc_vstdw(15,4,mode="s0"))
        a.pkt(mul(1,8,4),add("vadd16",7,0,15))
        a.pkt(mul(2,8,0),add("vadd16",1,2,7))
        a.pkt(mul(6,10,6),ca.enc_vb_vshift(5,1,1,logical=True))
        a.vadd16(14,2,5)
        a.vadd16(14,3,2)
        a.pkt(mul(7,9,7),add("vxor",13,1,13),load(3,3))
        a.vadd16(15,12,15)
        a.pkt(mul(5,10,5),add("vadd16",6,0,6),load(1,1))
        a.pkt(mul(2,11,0),load(0,14))
        a.vadd16(13,15,15)
        if last:
            a.label(end)
        a.pkt(ca.enc_vb_vshift(6,2,13,logical=True),load(2,2))
    # Drain the last two vectors without reading another input.
    a.nop(2)
    a.pkt(add("vadd16",5,4,5),ca.enc_vstdw(15,4,mode="s0"))
    a.vadd16(7,0,15)
    a.nop(1)
    a.vshift(5,1,1,logical=True)
    a.vadd16(15,12,15)
    a.nop(1)
    a.vxor(13,1,13)
    a.nop(1)
    a.vadd16(13,15,15)
    a.nop(2)
    a.vstdw(15,4,mode="s0")
    a.nop(3)


def emit_channel(a, mem, vec, n):
    assert n == 1920 and OUT + n + 64 <= min(mem.output, mem.control)
    const = mem.control + 1152
    history = mem.control + HISTORY
    assert mem.raw < mem.control < history and history + 128 <= 0x2c000
    assert history + 128 <= mem.output or mem.output + 2*n <= history
    a.label("channel")
    assert OUT + n + 64 + 640 + 64 <= mem.output
    sync_tip.emit(a, mem.output, mem.control + TIP_CONST, OUT + n + 64 + 640)
    # Convert signed byte pairs to two planar streams at 7-up fractional
    # bits. The scaling shift after left alignment is -9 - (up - 8).
    a.mov32_r(mem.control + 4, 0)
    a.mov32_r(history, 5)
    a.mov32_d(-9, 1)
    a.mov32_r(vec + 5*64, 6)
    a.vmovi(8, 1)
    a.ldw(0, 0)
    a.mov32_r(mem.output, 0)
    a.mov32_r(I, 1)
    a.mov32_r(Q, 2)
    a.vlddw(6, 7)
    a.vlddw(5, 6, mode="s0")
    a.vlddw(5, 8)
    a.sub(1, 0, 0)
    a.mov32_r(I - 64, 3)
    a.mov32_r(Q - 64, 4)
    a.mov32_r(history, 7)
    # Simulator contract: each 32-byte half uses the job number and the
    # inbound session in ACK, plus both shifted left by eight. Use only
    # single-issue slots in the existing waits. r5/r6 are free after
    # history and the mask load. a8..a15 hold four words from each half.
    a.label("job_tag")
    tag = OUT + n + 64 + 640
    a.mov32_r(tag, 5)
    a.mov32_r(tag + 32, 6)
    a.vmova_a0_vc0()
    a.vstdw(6, 3)
    a.vstdw(8, 4)
    # Four wide pipeline. The previous Q stores and the following raw
    # loads use LS0 alongside independent VB operations. Peel at the
    # batch boundary to keep all accesses inside the original buffers.
    raw, iv, qv = (9, 10, 11, 12), (4, 5, 6, 8), (0, 1, 2, 3)
    assert n % (32 * len(iv)) == 0
    for v in raw:
        a.vlddw(0, v, mode="s0")
    for src, dst in zip(raw, iv):
        a.vshiftw(src, 1, dst)
    for src, dst in zip(raw, qv):
        a.vand(src, 7, dst)
    # Keep the count-to-LCI and LCI-to-repeat distances at 8 and 5.
    # r3 is dead after the history store. Sequence and ACK are adjacent.
    a.mov32_d(n // (32 * len(iv)) - 2, 3)
    a.mov32_r(mem.control + 12, 3)
    for j in range(2):
        a.ldw(5, 8+j, post_inc=True)
        a.ldw(6, 12+j, post_inc=True)
    a.ldw(3, 4, post_inc=True)
    a.ldw(3, 5)
    a.mov_lci0(3)
    for j in range(2, 4):
        a.ldw(5, 8+j, post_inc=True)
        a.ldw(6, 12+j, post_inc=True)
    a.bkrep("planes_end")
    for v, nxt in zip(iv, raw):
        a.pkt(ca.enc_vb_vshiftw(v, 0, v), ca.enc_vlddw(0, nxt, mode="s0"))
    for q, i in zip(qv, iv):
        a.pkt(ca.enc_vb_vshiftw(q, 0, q), ca.enc_vstdw(i, 1, mode="s0"))
    for src, i, q in zip(raw, iv, qv):
        a.pkt(ca.enc_vb_vshiftw(src, 1, i), ca.enc_vstdw(q, 2, mode="s0"))
    for src, dst in zip(raw, qv):
        if dst == qv[-1]:
            a.label("planes_end")
        a.vand(src, 7, dst)
    # The plane loops leave the scalar accumulators untouched.
    a.nop(2)
    a.mov32_r(tag, 5)
    for v in iv:
        a.vshiftw(v, 0, v)
    for q, i in zip(qv, iv):
        a.pkt(ca.enc_vb_vshiftw(q, 0, q), ca.enc_vstdw(i, 1, mode="s0"))
    for v in qv:
        a.vstdw(v, 2, mode="s0")
    a.mov32_r(tag + 32, 6)
    a.shift(4, 8, 7, logical=True)
    a.shift(5, 8, 1, logical=True)
    # Keep the last 32 samples of each plane at their original gain.
    # After a gap or CP piece the viewer repairs the affected prefix.
    a.vstdw(iv[-1], 7, mode="s0")
    a.vstdw(qv[-1], 7)
    a.cmp_eq_imm4(2, UNFILTERED)  # a2 = BOX[7], validated before the call
    a.mov32_r(I, 0)
    a.mov32_r(Q, 1)
    a.br("angles", cc="pr0")
    a.nop(2)
    a.mov32_r(const+len(TABLE), 7)
    a.vmovi(-16, 1)
    a.vmovi(16, 2)
    a.mov32_d(0, 6)  # scalar plane index, distinct from vector 6
    for v in range(8, 13):
        a.vlddw(7, v, mode="s0")
    # Reuse the hardware-loop body for Q, including its prefetch guard.
    # Set the scalar flag after reading it and branch once after I.
    assert Q + 2*n + 64 <= FI
    emit_fir(a, I, Q - 64, FI, n, "fir_end")
    a.cmp_eq_zero(6, pr=0)
    a.mov32_d(1, 6)
    for r in range(4):
        a.mov32_r(Q-12+4*r, r)
    a.mov32_r(FQ - 128, 4)
    a.br("fir_plane", cc="pr0")
    a.nop(2)

    a.mov32_r(FI, 0)
    a.mov32_r(FQ, 1)
    a.label("angles")
    # Store the current angle during the next group. The first store is the discriminator's zero predecessor
    # in the reserved vector before AZ. Drain the final result once.
    assert FQ + 2*n <= AZ - 64
    a.mov32_d(n // 32 - 1, 3)
    prime_phase(a, const, streamed=True)
    a.mov32_r(mem.control+3904, 3)
    a.mov_lci0(3)
    a.mov32_r(AZ - 64, 2)
    a.vxor(2, 2, 2)
    a.vmovi(-8, 0)
    # Last speculative loads stay within the private padding of each plane.
    for src, limit in ((I, Q-64), (Q, FI-128), (FI, FQ-128), (FQ, AZ-64)):
        assert src + 2*n + 64 <= limit
    a.vlddw(0, 0, mode="s0")
    a.vlddw(1, 1, mode="s0")
    a.bkrep("angles_end")
    emit_phase(a, const, primed=True, loop_end="angles_end", powers=mem.control+3904)
    # Both paths reach this drain once. FIR uses a3/a6 and r0..4/r7,
    # phase uses a0/a3 and r0..3/r7. The remaining tags survive both.
    a.nop(2)
    a.bxor(4, 8)
    a.vshiftw(2, 0, 2, logical=True)
    a.bxor(4, 12)
    a.bxor(5, 9)
    a.vstdw(2, 2, mode="s0")
    a.bxor(5, 13)
    a.bxor(7, 10)
    a.bxor(7, 14)

    # The preceding phase is zero only at the start of the job. Load
    # the preceding *word* and roll its upper half into the current word
    # so adjacent lanes, vectors and rows share the same FM history.
    a.label("discriminator")
    a.mov32_r(vec + 10*64, 4)
    a.mov32_r(AZ, 0)
    assert n == 1920 and AZ + 2*n <= OUT - 64
    a.mov32_r(OUT - 64, 1)
    a.mov32_r(AZ - 4, 2)
    a.vlddw(4, 7)                # 0x00ff00ff
    a.vmovi(-16, 0)
    a.vmovi(8, 1)
    a.vmovi(16, 2)
    # Prime the counter before reading the phase window.
    a.mov32_d(n // 128 - 1, 3)
    # Write only the four marked words per half, before any output DMA.
    a.bxor(1, 11)
    a.bxor(1, 15)
    for j in range(2):
        a.stw(8+j, 5, post_inc=True)
        a.stw(12+j, 6, post_inc=True)
    a.nop(1)
    a.mov_lci0(3)
    for j in range(2, 4):
        a.stw(8+j, 5, post_inc=True)
        a.stw(12+j, 6, post_inc=True)
    a.nop(1)
    # Pipeline two 64-sample pairs through one repeat. Prime both delta
    # halves with zero: the first store lands in the private guard before
    # OUT, then 29 real stores and the drain fill exactly N bytes.
    a.vxor(6, 6, 6)
    a.vxor(8, 8, 8)
    a.bkrep("pair_end")
    for second in (False, True):
        if second:
            a.nop(1)  # both halves need distance three to packing
        a.pkt(ca.enc_vb_alu("vand", 6, 7, 6), ca.enc_vlddw(2, 2, mode="s0"))
        a.pkt(ca.enc_vb_vshiftw(8, 1, 8), ca.enc_vlddw(0, 0, mode="s0"))
        a.pkt(ca.enc_vb_vshift(2, 0, 2, logical=True), ca.enc_vlddw(2, 3, mode="s0"))
        a.pkt(ca.enc_vb_vshift(0, 2, 4, logical=True), ca.enc_vlddw(0, 1, mode="s0"))
        a.vshift(3, 0, 3, logical=True)
        a.vshift(1, 2, 5, logical=True)
        a.vxor(8, 6, 9)
        a.vxor(2, 4, 2)
        a.vxor(3, 5, 3)
        a.pkt(ca.enc_vb_alu("vsub16", 0, 2, 6), ca.enc_vstdw(9, 1, mode="s0"))
        if second:
            a.label("pair_end")
        a.vsub16(1, 3, 8)
    a.nop(3)
    # Keep only the low byte of each delta, then drain the last pair.
    a.vand(6, 7, 6)
    a.vshiftw(8, 1, 8)
    a.nop(2)
    a.vxor(8, 6, 9)
    a.nop(2)
    a.vstdw(9, 1, mode="s0")
    a.nop(3)
    a.label("edges")
    # Keep both IQ edges except for one aligned phase anchor in the tail.
    # The viewer can recover the final phase from just the last 33 deltas.
    a.mov32_r(mem.output, 2)
    a.mov32_r(mem.output+2*n-32, 3)
    a.mov32_r(AZ + 2*(n-34), 4)
    a.mov32_r(OUT + n + 32, 5)
    a.nop(1)
    a.pkt(ca.enc_vlddw(2, 0, unit=0, vu=0), ca.enc_vlddw(3, 0, unit=1, vu=1))
    a.ldw(4, 0)
    a.nop(3)
    a.vstdw(0, 1)
    a.nop(3)
    a.stw(0, 5)
    a.nop(3)
    a.ret()
    a.nop(2)
