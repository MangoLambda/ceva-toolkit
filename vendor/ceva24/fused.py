# SPDX-License-Identifier: AGPL-3.0-or-later
"""MRS1 only. Adapt the pinned FE27 transpose and complex sums (THIRD-PARTY.md).
The alternate 16-byte row stride produces even and odd lanes directly.
"""
from native import N3_SIM as MEM, ca, emit_idle_check, emit_wait

RING = 0x100000  # Synthetic address in the emulator
RING_END = 0x110000
N = 1920  # 125 us at 15.36 MSPS. Both raw widths divide a capture subframe.
BLOCK = N * 8

# At 20 MHz, cover the complete checked ring interval exactly once.
# Fetch the first cache line of each subsequent part early so even the
# final transpose load of the previous part cannot touch an in-flight line.
WIDE_PARTS = 4
WIDE_STEP = BLOCK * 2 // WIDE_PARTS
assert N % (32 * WIDE_PARTS) == 0 and WIDE_STEP % 64 == 0


def transfer(a, ext, local, control):
    # None selects the checked ring address already in r3.
    if ext is not None:
        a.mov32_r(ext, 3)
    a.mov32_r(local, 4)
    a.mov32_r(control, 5)
    a.call_label("ddma")
    a.nop(2)


def emit_transfer(a):
    # Split transfers issue once, do independent arithmetic, then join
    # at the existing bounded wait. All callers are in the outer worker.
    # Keep whole transfers as a fall-through path with no nested calls.
    a.label("dma_begin")
    begin_transfer(a)
    a.ret()
    a.nop(2)
    a.label("ddma")
    begin_transfer(a)
    a.label("dma_wait")
    emit_wait(a, "pending")
    a.ret()
    a.nop(2)


def begin_transfer(a):
    emit_idle_check(a, 0x24)
    for src, reg in enumerate((0x1c, 0x20, 0x24), 3):
        a.mov12_r(reg, 1)
        a.nop(2)
        a.cpm_out(src, 1)


def emit_source(a, staged, vec, mem=MEM):
    # The KAT always uses the immutable staging span. Live commands
    # carry a relative byte offset, never an absolute address.
    wide = mem != MEM
    size = BLOCK * (2 if wide else 1)
    a.mov32_r(mem.control + 12, 0)
    a.mov32_r(mem.control + 24, 1)
    a.mov32_r(staged, 3)
    a.mov32_d(0xfff0003f, 5)  # exclude high bits before signed limit check
    a.mov32_d(RING_END - RING - size, 7)
    a.mov32_d(RING, 8)
    a.ldw(0, 0)
    a.ldw(1, 2)
    a.nop(5)
    a.cmp_eq_imm4(0, 1)
    a.mov_a_to_a(3, 2)
    a.nop(2)
    a.br("fixture", cc="pr0")
    a.nop(2)
    a.band(5, 3)
    a.sub(7, 2, 7)
    a.add(8, 2, 8)
    a.nop(5)
    a.mov_d_to_r(10, 7)
    a.cmp_eq_zero(3, pr=0)
    a.mov_d_to_r(3, 8)
    a.nop(2)
    a.tsts_bit(2, 31, "prs0")
    a.nop(2)
    a.br("fault", cc="prs0")
    a.nop(2)
    a.br("input", cc="pr0")
    a.nop(2)
    a.br("fault")
    a.nop(2)
    # Cold start only: take one bounded snapshot, then replicate it
    # locally. No dependent reads or vector stores while DDMA is busy.
    # r1 stays on the DDMA status register for the common wait below.
    a.label("fixture")
    if wide:
        a.mov32_d(0, 8)  # no live ring reads, including the later parts
    fixture = BLOCK // 2
    transfer(a, staged, mem.raw, 0x1c000000 | fixture)
    copies = range(2, 1 + size // fixture)
    a.mov32_r(mem.raw, 0)
    for r in copies:
        a.mov32_r(mem.raw + (r-1)*fixture, r)
    a.mov12_r(64, "s0")
    a.mov32_d(fixture // 64 - 1, 3)
    a.nop(7)
    a.mov_lci0(3)
    a.nop(4)
    a.bkrep("replica_end")
    a.vlddw(0, 0, mode="s0")
    a.nop(3)
    for r in copies:
        if r == copies[-1]:
            a.label("replica_end")
        a.vstdw(0, r, mode="s0")
    a.nop(3)
    a.br("expand")
    a.nop(2)
    a.label("input")
    a.mov32_r(mem.raw, 4)
    a.mov32_r(0x1c000000 | (WIDE_STEP + 64 if wide else size), 5)
    a.call_label("dma_begin")
    a.nop(2)

    # Ring jobs still overlap coefficient expansion with the ring read.
    a.label("expand")
    a.mov32_r(mem.control + 1024, 6)
    a.mov32_r(vec, 7)
    a.mov12_r(64, "s0")
    # Prime vc0 with the first of the twelve coefficients. In each
    # eight-packet iteration, load the next word while broadcasting and
    # storing the current one. Preserve the 6-packet ldw-to-vmova, 4-packet
    # vmova-to-vfill and 5-packet vfill-to-store separations. Drain once
    # without looking beyond the original twelve words.
    a.mov32_d(10, 3)
    a.nop(1)
    a.ldw(6, 0, post_inc=True)
    a.nop(5)
    a.mov_lci0(3)
    a.vmova_a0_vc0()
    a.nop(2)
    a.bkrep("expand_end")
    a.ldw(6, 0, post_inc=True)
    a.nop(1)
    a.vfill(0, 0)
    a.nop(3)
    a.vmova_a0_vc0()
    a.label("expand_end")
    a.vstdw(0, 7, mode="s0")
    a.nop(2)
    a.vfill(0, 0)
    a.nop(4)
    a.vstdw(0, 7, mode="s0")
    a.nop(4)
    a.call_label("dma_wait")
    a.nop(2)


def average_rows(a, vec, odd):
    # The first transpose gave us 14/15. Extract the adjacent records
    # before reusing the source lanes. Two boot vectors mask byte carries.
    a.vtransdw(0, 1, 2, 3, 2, 8, 9, 0)
    a.vtransdw(4, 5, 6, 7, 2, 8, 9, 1)
    # Once the transpose is done the two masks may replace the raw
    # registers. Drain one coefficient vector alongside each VB operation
    # after that adjacent record was consumed. Keep the even sum in v12.
    a.vlddw(3, 6, mode="s0")
    a.vlddw(3, 7, mode="s0")
    # Start both XORs before either AND. This brings the first average
    # forward by one packet while retaining a distance of four to the
    # extraction shift. Load each coefficient only after its source dies.
    a.vxor(14, 8, 0)
    a.vxor(15, 9, 1)
    a.vand(14, 8, 2)
    a.pkt(ca.enc_vb_vshift(0, 2, 4, logical=True), ca.enc_vlddw(7, 8, mode="s0"))
    a.vshift(1, 2, 5, logical=True)
    a.vand(15, 9, 3)
    # Per signed byte ((x & y) + (((x ^ y) >> 1) & 127)) ^ ((x ^ y) & 128).
    for index, op in enumerate((("vand", 4, 7, 4), ("vand", 5, 7, 5),
                                ("vand", 0, 6, 0), ("vadd32", 4, 2, 4),
                                ("vadd32", 5, 3, 5)), 9):
        load = [ca.enc_vlddw(7, index, mode="s0")] if index < 12 or not odd else []
        a.pkt(ca.enc_vb_alu(*op), *load)
    a.vand(1, 6, 1)
    a.vxor(4, 0, 14)
    a.mov32_r(vec + (6 if odd else 0)*64, 7)
    a.vxor(5, 1, 15)


def emit_combine(a, mem):
    """a0 holds gain, a8 holds the checked ring base or zero for the KAT.

    The worker owns all input until the final wait. The channel may only
    reuse raw storage after every part is complete. No additional doorbell,
    copy or CP handoff is needed between parts.
    """
    # Prime the delayed pack once per job, across all DMA parts. The
    # first vector goes into reserved space immediately before output.
    # Narrow: unused between the FM result and IQ. Wide: final 64 bytes
    # of control, beyond the angle powers and all persistent FIR history.
    assert mem.output-64 >= mem.raw+BLOCK*(1 if mem == MEM else 2)+64
    if mem != MEM:
        assert mem.output-64 == mem.control+4032
    a.vxor(7, 7, 7)
    a.vxor(6, 6, 6)
    a.vxor(10, 10, 10)
    if mem == MEM:
        a.call_label("fused")
        a.nop(2)
        drain(a)
        return

    for part in range(WIDE_PARTS):
        more = part + 1 < WIDE_PARTS
        if more:
            # Issue the next DMA while combining the current part. All
            # offsets are fixed and relative to the original checked base.
            off = (part + 1) * WIDE_STEP + 64
            length = min(WIDE_STEP, BLOCK * 2 - off)
            a.cmp_eq_zero(8, pr=0)
            a.mov32_d(off, 7)
            a.nop(2)
            a.br(f"combine{part}", cc="pr0")
            a.nop(2)
            a.add(8, 7, 7)
            a.mov32_r(mem.raw + off, 4)
            a.mov32_r(0x1c000000 | length, 5)
            a.nop(4)
            a.mov_d_to_r(3, 7)
            a.call_label("dma_begin")
            a.nop(2)
            a.label(f"combine{part}")

        # r0 advances by 15 * (7*s1+s2) = 7680 per part and r2 by
        # 15 * 64 = 960. Both survive DMA begin/wait. Other pointers
        # share DDMA registers and must be reloaded at each boundary.
        if part == 0:
            a.mov32_r(mem.raw, 0)
            a.mov32_r(mem.output-64, 2)
        for ptr, off in ((1, 256), (4, 16), (5, 272)):
            a.mov32_r(mem.raw + part * WIDE_STEP + off, ptr)
        a.call_label("fused")
        a.nop(2)
        if more:
            a.mov12_r(0x24, 1)
            a.call_label("dma_wait")
            a.nop(2)
    drain(a)


def drain(a):
    """After the final group complete the pack without an extra gather."""
    a.vxor(7, 6, 7)
    a.nop(1)
    a.vshift(7, 3, 7, logical=True)
    a.nop(2)
    a.vxor(10, 7, 10)
    a.nop(2)
    a.vstdw(10, 2, mode="s0")


def emit_fused(a, vec, mem=MEM):
    wide = mem != MEM
    scale = 2 if wide else 1
    a.label("fused")
    groups = N // 32 // (WIDE_PARTS if wide else 1)
    a.mov32_d(groups - 1, 3)
    a.vlbf(1, "vps0")
    a.vlbf(3, "vmsn0")
    a.vmova_a0_vc0()
    a.vmovi(16, 3)
    a.mov12_r(64, "s0")
    a.mov12_r(16*scale, "s1")
    a.mov12_r(144*scale, "s2")  # 7*16 + 144 = 32 samples
    a.mov_lci0(3)
    if not wide:
        a.mov32_r(mem.output-64, 2)
        for ptr, off in ((0, 0), (1, 128), (4, 8), (5, 136)):
            a.mov32_r(mem.raw + off, ptr)
        a.mov32_r(vec, 7)
    else:
        a.mov32_r(vec, 7)
        a.nop(2)
    a.bkrep("pack_end")
    a.label("pack_head")
    # vtransdw selects two adjacent antenna words from each row.
    # The final row reads 24 extra bytes inside the DMEM guard.
    for odd in range(2):
        r = 4 * odd
        # Start the odd gather as soon as the final even pair is issued.
        # Temporary v5/v6 hold both imaginary pairs past rows 0 and 1.
        # The shift frees v7 before row 7 and leaves its result in v14.
        # The even gather instead finishes the PREVIOUS packed vector.
        # v6 and v7 stay live until packets 1 and 6, respectively, before
        # the new loads at packets 6 and 7. v10 is stored at packet 9.
        # This also works across parts since DMA touches no vector state.
        finish = {1: ca.enc_vb_alu("vand", 12, 4, 12),
                  2: ca.enc_vb_alu("vadd16", 5, 6, 7),
                  5: ca.enc_vb_vshift(7, 3, 14, logical=True)} if odd else {
                  0: ca.enc_vb_vmovi(8, 1),
                  1: ca.enc_vb_alu("vxor", 7, 6, 7),
                  3: ca.enc_vb_vshift(7, 3, 7, logical=True),
                  6: ca.enc_vb_alu("vxor", 10, 7, 10)}
        if wide and not odd:
            finish[2] = ca.enc_vb_vmovi(-1, 2)
        for k in range(8):
            mode = "s2" if k == 7 else "s1"
            op = [finish[k]] if k in finish else []
            a.pkt(*op, ca.enc_vlddw(r, k, mode=mode, unit=0, vu=0),
                  ca.enc_vlddw(r+1, k, mode=mode, unit=1, vu=1))
        if not wide and not odd:
            a.vlddw(7, 8, mode="s0")
            a.vstdw(10, 2, mode="s0")
            a.label("packed")
            for v in (9, 10, 11, 12):
                a.vlddw(7, v, mode="s0")
        elif odd:
            a.vadd16(14, 12, 12)
            if wide:
                a.mov32_r(mem.control + 64, 3)
            else:
                a.nop(1)
        else:
            a.mov32_r(mem.control + 64, 3)
            a.vstdw(10, 2, mode="s0")
            a.label("packed")
        # The last row enters the *second* transpose, four packets
        # after its load even with only two slots between loads and VB.
        a.vtransdw(0, 1, 2, 3, 0, 14, 15, 0)
        a.vtransdw(4, 5, 6, 7, 0, 14, 15, 1)
        if wide:
            average_rows(a, vec, odd)
        # Both XOR results have four packets to settle. The narrow
        # transpose writes half vectors and retains its original guard.
        if not wide and not odd:
            a.vlddw(7, 13, mode="s0")
            a.nop(2)
        else:
            a.nop(1 if wide else 3)
        a.vshiftw(14, 1, 0)
        a.vand(14, 13, 1)
        a.vshiftw(15, 1, 2)
        a.vand(15, 13, 3)
        # All four inputs are consumed in their production order,
        # at least four packets from each extraction to its first multiply.
        for k in range(8):
            mul = ca.enc_va_vmpyxp_conj(k % 4, 8 + ((k % 4) ^ (k // 4)), (k + 4) % 8)
            if odd and k in (4, 5, 7):
                # Read bias and the two clipping constants. The raw
                # inputs v14/v13 are dead. v9 was last read at k=4.
                a.pkt(mul, ca.enc_vlddw(7, {4: 14, 5: 13, 7: 9}[k], mode="s0"))
            elif k == 6:
                a.pkt(mul, ca.enc_vb_alu("vsub16", 4, 5, 4))
            else:
                a.pkt(mul)
        # In both passes the first reduction starts at packet 6. The
        # earliest read is five packets after its VA producer. Bias the
        # masked odd real sum before adding the shifted imaginary sum.
        if odd:
            a.pkt(ca.enc_vb_alu("vsub16", 6, 7, 6), ca.enc_vlddw(7, 15, mode="s0"))
            a.pkt(ca.enc_vb_vmovi(-15, 1), ca.enc_vlddw(7, 10, mode="s0"))
            a.pkt(ca.enc_vb_alu("vadd16", 0, 1, 0), ca.enc_vlddw(6, 5, mode="s0"))
            a.pkt(ca.enc_vb_alu("vadd16", 4, 6, 4), ca.enc_vlddw(7, 11, mode="s0"))
            a.vadd16(2, 3, 2)
            # v14 = bias, v13 = -128, v15 = +127. Keep the unused -129
            # load in v9 to preserve the table format and memory trace.
            # v5 selects the low real sum and v11 the packed even pair.
            a.vadd16(12, 14, 12)
            a.vand(4, 5, 4)
            a.vadd16(0, 2, 0)
            a.vshiftw(12, 0, 12)
            a.vadd16(4, 14, 4)
            a.vshift(0, 3, 0, logical=True)
            # For each signed x both -128+x and -128-x have their sign
            # bit set exactly when -128 < x < 128. The newly excluded
            # -128 is already its own negative rail. One dual-output
            # VB op therefore replaces a separate add and subtract.
            # Allow four intervening packets before either result is
            # read, as for the N3 CORDIC fold, even for a mask consumer.
            a.vaddsub16(13, 12, 6, 3)
            a.vshiftw(12, 1, 5)
            a.vadd16(4, 0, 8)
            a.vmovi(-8, 2)
            a.vxor(15, 5, 7)
            a.vshiftw(8, 0, 8)
            a.vand(6, 3, 1)
            a.vxor(12, 7, 0)
            a.vaddsub16(13, 8, 2, 3)
            a.vshiftw(1, 1, 1)
            a.vshiftw(8, 1, 4)
            a.vand(10, 7, 7)
            a.vand(1, 0, 0)
            a.vand(2, 3, 2)
            a.vxor(15, 4, 4)
            a.vxor(0, 7, 0)
            a.vshiftw(2, 1, 2)
            a.vxor(8, 4, 1)
            # The selected difference (x ^ rail) & in_range has no bits
            # above bit 6. It is zero outside the byte range, and x and
            # its same-sign rail match in bits 7..15 inside the range.
            # Masking the rail early yields the same unsigned low byte.
            a.vand(10, 4, 4)
            a.vand(1, 2, 1)
            a.vshift(0, 2, 3, logical=True)
            a.mov32_r(vec, 7)
            a.vxor(1, 4, 7)
            a.vxor(0, 3, 10)
            a.vshift(7, 2, 6, logical=True)
            a.label("pack_end")
            a.vand(11, 10, 10)
            a.nop(2)
            a.ret()
            a.nop(2)
        else:
            a.vsub16(6, 7, 6)
            a.mov32_r(vec + 4*64, 6)
            a.vadd16(0, 1, 5)
            a.vadd16(4, 6, 4)
            a.vadd16(2, 3, 6)
