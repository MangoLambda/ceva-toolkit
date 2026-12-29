# SPDX-License-Identifier: AGPL-3.0-or-later
"""Sparse per-arm products for adaptation, before the channel reuses raw DMEM."""
from native import ca, N3_SIM
from fused import average_rows

LANES = 16
PAIRS = tuple((i, j) for i in range(4) for j in range(i, 4))
BYTES = len(PAIRS) * 4 * LANES


def emit_products(a, mem, vec, n, tail):
    """Input transfer and MRC are complete. Preserve mode in a2 and all history.

    Gather 16 equally spaced snapshots from the entire raw piece. Half loads
    use the same split across the two vector units as the MRC transpose.
    Wide snapshots average consecutive signed bytes *before* correlation.
    """
    wide = mem != N3_SIM
    stride = 16 if wide else 8
    step = stride * (n // LANES)
    assert n % LANES == 0 and step % 64 == 0
    assert tail % 64 == 0 and tail + BYTES <= min(mem.output, mem.control)
    assert n + 64 + BYTES <= 2*n
    a.label("products")
    a.mov32_r(mem.raw, 0)
    a.mov32_r(mem.raw + 8*step, 1)
    a.mov32_r(step, "s1")
    a.mov32_r(tail, 2)
    a.mov32_r(mem.control + 64, 3)
    a.mov32_r(vec, 7)
    a.vmovi(-1, 2)
    a.vmovi(8, 1)
    for k in range(8):
        a.pkt(ca.enc_vlddw(0, k, mode="s1", unit=0, vu=0),
              ca.enc_vlddw(1, k, mode="s1", unit=1, vu=1))
    if not wide:
        a.mov32_r(vec + 4*64, 7)
    a.vmovi(-16, 0)
    a.vmovi(16, 3)
    a.nop(2)
    a.vtransdw(0, 1, 2, 3, 0, 14, 15, 0)
    a.vtransdw(4, 5, 6, 7, 0, 14, 15, 1)
    if wide:
        average_rows(a, vec, False)
    else:
        a.vlddw(7, 12, mode="s0")
        a.vlddw(7, 13, mode="s0")
    a.nop(4)

    # Split [I0 Q0 I1 Q1] bytes into signed halfwords scaled by 256.
    # vi12 masks a low half, vi13 the high byte in each half.
    for j in (0, 2):
        a.vshiftw(14+j//2, 1, j)
        a.vand(14+j//2, 13, j+4)
    for j in (0, 2):
        a.vshift(j, 0, 8+j, logical=True)
        a.vshift(j+4, 3, 9+j, logical=True)
        a.vand(j, 12, j)
        a.vand(j+4, 12, j+5)
    for j in (0, 2):
        a.vxor(j, 9+j, j)
        a.vxor(j+5, j+4, j+5)
    a.nop(2)
    for j in (0, 2):
        a.vxor(j+5, 8+j, j+1)
    a.nop(3)

    # vi0..3 contain [I,Q] * 256 and vi4..7 contain [I,Q] * 128.
    # The existing MRC mode (vps0=1, >>15) yields exact signed products.
    # Only +32768 wraps. Its -32768 sentinel is impossible for signed
    # byte real products, whose true lower bound is -32512.
    for k in range(4):
        a.vshiftw(k, 2, k+4)
    a.nop(3)
    # Reclaim source registers only after their final read.
    output = (8, 9, 10, 11, 0, 4, 5, 1, 6, 2)
    for (i, j), dest in zip(PAIRS, output):
        a.vmpyxp_conj(i, j+4, dest)
    a.nop(4)
    for k in output:
        a.vstdw(k, 2, mode="s0")
    a.nop(3)
