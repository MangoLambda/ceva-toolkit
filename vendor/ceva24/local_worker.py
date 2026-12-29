# SPDX-License-Identifier: AGPL-3.0-or-later
"""N3 shared memory MRC worker with sequence acknowledgements."""
import struct

from native import N3_SIM as MEM, N3_WIDE, ca, cs, STREAM_INPUT, STREAM_OUTPUT
from fused import N, emit_source, emit_combine, emit_fused, transfer, emit_transfer
from products import BYTES as PRODUCT_BYTES, emit_products
from channel import emit_channel, IQ, OUT, UNFILTERED

PARAMS, VEC = MEM.control + 64, MEM.control + 128
DESCRIPTOR = struct.pack("<4I", MEM.raw, MEM.sums, N // 16, VEC)
STREAM_ID = 0x3153524D  # "MRS1", one external job at a time
RUN, STOP, DONE, STOPPED = 1, 2, 3, 4
IDLE_POLLS = 0x10000000
BOX = 0x120000  # one 32-byte doorbell, then vectors at +128


def program(*, wide=False):
    mem = N3_WIDE if wide else MEM
    cmd, shift, ident, seq, ack = (mem.control + 4*i for i in range(5))
    status_addr, vec = cmd+20, cmd+(192 if wide else 128)
    a = ca.CevaAsm(MEM.origin)

    def store(address, value):
        a.mov32_r(address, 0)
        a.mov32_d(value, 0)
        a.nop(5)
        a.stw(0, 0)
        a.nop(2)

    def reply(status):
        a.mov32_r(seq, 0)
        a.mov32_r(ack, 1)
        a.nop(3)
        a.ldw(0, 0)
        a.nop(5)
        a.stw(0, 1)
        a.nop(2)
        store(cmd, 0)
        store(status_addr, status)
        transfer(a, BOX, cmd, 0x5c000020)

    a.pad_to(mem.entry)
    a.sp_init_dmem()
    a.vec_init()
    if not wide:  # shared polling replaces all 32 bytes before dispatch
        for word in (cmd, seq, ack, status_addr):
            store(word, 0)
    if not wide:
        store(ident, STREAM_ID)
    a.label("idle")
    # Keep the idle wait finite.
    a.mov32_d(IDLE_POLLS, 6)
    a.nop(5)
    a.label("listen")
    # Never start a mailbox read without enough budget to dispatch
    # its command. A STOP on the final read must still get a reply.
    a.cmp_eq_zero(6, pr=0)
    a.nop(2)
    a.br("fault", cc="pr0")
    a.nop(2)
    a.sub_imm(6, 1, 6)
    transfer(a, BOX, cmd, 0x1c000020)
    a.mov32_r(cmd, 4)
    a.mov32_d(8 * N + 64, 4)
    a.nop(4)
    a.label("poll")
    a.ldw(4, 1)
    a.label("loaded")
    a.sub_imm(4, 1, 4)
    a.nop(5)
    a.cmp_eq_zero(4, pr=0)
    a.cmp_eq_zero(1, pr=1)
    a.nop(2)
    a.br("fault", cc="pr0")
    a.nop(2)
    a.br("listen", cc="pr1")
    a.nop(2)
    for value, label in ((RUN, "combine"), (STOP - RUN, "stop")):
        a.sub_imm(1, value, 1)
        a.nop(5)
        a.cmp_eq_zero(1, pr=0)
        a.nop(2)
        a.br(label, cc="pr0")
        a.nop(2)
    a.br("fault")
    a.nop(2)

    a.label("combine")
    store(ident, STREAM_ID)
    transfer(a, BOX + 128, mem.control + 1024, 0x1c000040)
    emit_source(a, STREAM_INPUT, vec, mem=mem)
    a.mov32_r(shift, 4)
    a.nop(3)
    a.ldw(4, 0)
    a.nop(5)
    emit_combine(a, mem)
    a.mov32_r(cmd+28, 0)
    a.nop(3)
    # Preserve BOX[7] in a2 for the channel's filter selection.
    a.ldw(0, 2)
    a.nop(5)
    a.cmp_eq_zero(2, pr=0)
    a.cmp_eq_imm4(2, UNFILTERED, pr=1)
    a.nop(2)
    a.br("fm", cc="pr0")
    a.nop(2)
    a.br("fm", cc="pr1")
    a.nop(2)
    a.cmp_eq_imm4(2, IQ)
    a.nop(2)
    a.br("iq", cc="pr0")
    a.nop(2)
    a.br("fault")
    a.nop(2)
    a.label("iq")
    transfer(a, STREAM_OUTPUT, mem.output, 0x5c000000 | (2 * N))
    a.br("sent")
    a.nop(2)
    a.label("fm")
    emit_products(a, mem, vec, N, OUT + N + 64)
    a.call_label("channel")
    a.nop(2)
    transfer(a, STREAM_OUTPUT, OUT, 0x5c000000 | (N + 64 + PRODUCT_BYTES + 64))
    a.label("sent")
    if wide:
        # Keep the STOP decision in a6 across the bounded reply DMA.
        a.mov32_d(DONE, 6)
        a.br("publish")
        a.nop(2)
        a.label("stop")
        store(ident, 0)
        a.mov32_d(STOPPED, 6)
        a.label("publish")
        a.mov32_r(seq, 0)
        a.mov32_r(ack, 1)
        a.mov32_r(status_addr, 2)
        a.mov32_r(cmd, 3)
        a.ldw(0, 0)
        a.mov32_d(0, 2)
        a.stw(6, 2)
        a.nop(3)
        a.stw(0, 1)
        a.stw(2, 3)
        transfer(a, BOX, cmd, 0x5c000020)
        a.sub_imm(6, DONE, 6)
        a.nop(5)
        a.cmp_eq_zero(6, pr=0)
        a.nop(2)
        a.br("idle", cc="pr0")
        a.nop(2)
        a.label("fault")
    else:
        reply(DONE)
        a.br("idle")
        a.nop(2)
        a.label("stop")
        store(ident, 0)
        reply(STOPPED)
        a.label("fault")
    a.halt()
    emit_transfer(a)
    emit_fused(a, vec, mem)
    emit_channel(a, mem, vec, N)
    blob, words = a.finalize()
    if ca.unswizzle_128(blob) != words:
        raise cs.SimError("invalid local worker fetch order")
    return words, a.labels
