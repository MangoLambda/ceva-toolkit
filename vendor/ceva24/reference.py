# SPDX-License-Identifier: AGPL-3.0-or-later
"""Sequential arithmetic for one filtered job, independent of vector code."""
import math
import struct

N = 1920


def scalar(i, q):
    """Reference rotations with Python integers, no dependence on the DSP table."""
    x = i if i >= 0 else ~i
    y = q if q >= 0 else ~q
    if max(x, y) < 128:
        x, y = 64*x + 32, 64*y + 32
    else:
        x, y = x // 2, y // 2
    x, y, angle = x + y, y - x, 8192
    for k in range(1, 9):
        sign = -1 if y < 0 else 1
        x, y = x + sign * (y >> k), y - sign * (x >> k)
        angle += sign * round(math.atan(2**-k) * 65536 / math.tau)
    if i < 0:
        angle = 32768 - angle
    if q < 0:
        angle = -angle
    return ((angle + 128) >> 8) & 255


def sync_reference(iq, pal=False):
    assert len(iq) == 2*N
    pairs = list(struct.iter_unpack("bb", iq))
    w = math.tau * (63/320 if pal else 49/256)
    c = [round(512*math.cos(k*w)) for k in range(24)]
    s = [round(512*math.sin(k*w)) for k in range(24)]
    mask = bytearray(N//16)
    for j in range(1, len(mask)-1):
        r = t = p = 0
        for k, (x, y) in enumerate(pairs[16*j-8:16*j+16]):
            r += (x*c[k]-y*s[k]) >> 7
            t += (x*s[k]+y*c[k]) >> 7
            p += x*x+y*y
        mask[j] = ((r*r+t*t) >> 14) > (((p >> 5)*4485) >> 15)
    return mask


def product_reference(raw):
    """Direct signed-byte check, independent of vector layout and transpose."""
    stride = len(raw) // N
    if stride not in (8, 16) or len(raw) != stride*N:
        raise ValueError("expected a full four-antenna piece")
    samples = memoryview(raw).cast("b")
    snapshots = []
    for off in range(0, len(raw), 120 * stride):
        x = list(samples[off:off+8])
        if stride == 16:
            x = [(s + samples[off+8+i]) // 2 for i, s in enumerate(x)]
        snapshots.append(list(zip(x[::2], x[1::2])))
    words = []
    for i in range(4):
        for j in range(i, 4):
            for snapshot in snapshots:
                a, b = snapshot[i]
                c, d = snapshot[j]
                words += [(a*c + b*d) & 65535, (b*c - a*d) & 65535]
    return struct.pack("<320H", *words)


def job_words(lanes,seq,generation=0):
    assert len(lanes)==64
    value=bytearray(lanes)
    for pos in [0,32]:
        for j,num in enumerate((seq,generation,(seq<<8)&0xffffffff,(generation<<8)&0xffffffff)):
            b=num.to_bytes(4,'little')
            for i in range(4):value[pos+4*j+i]^=b[i]
    return bytes(value)


def packed_sync(iq, pal=False):
    mask = sync_reference(iq, pal)
    lane_words = []
    for k in range(16):
        start = (1 if k < 8 else 55) + k % 8
        lane_words.append(sum(mask[start + 8*b] << (7-b) for b in range(8)))
    return b"".join(bytes([v, 255-v, v, 255-v]) for v in lane_words)


def reference(raw, weights, bias, gain):
    """Scalar signed IQ, independent of the DSP's vector layout."""
    samples = memoryview(raw).cast("b")
    stride = len(raw) // N
    out = bytearray()
    for off in range(0, len(raw), stride):
        x, y = bias
        for j in range(0, 8, 2):
            i, q = samples[off+j:off+j+2]
            if stride == 16:
                i = (i + samples[off+j+8]) // 2
                q = (q + samples[off+j+9]) // 2
            wr, wi = weights[j:j+2]
            x += i * wr - q * wi
            y += q * wr + i * wi
        for value in (x, y):
            rounded = ((value << gain) + 128) // 256
            out.append(max(-128, min(127, rounded)) & 255)
    return bytes(out)


ZERO_HISTORY = ((0,) * 32,) * 2


def fm(iq, gain, history=ZERO_HISTORY):
    """Independent sequential model, with history scaled at each job's gain."""
    def plane(samples, previous):
        x = previous[-6:] + samples
        for k in range(N):
            yield (2 + ((25541 * x[k+3]) >> 15)
                   + ((5712 * (x[k+2] + x[k+4])) >> 15)
                   + ((-2756 * (x[k+1] + x[k+5])) >> 15)
                   + ((657 * (x[k] + x[k+6])) >> 15))

    signed = memoryview(iq).cast("b")
    axes = [tuple(s << (7 - gain) for s in signed[j::2]) for j in (0, 1)]
    angles = bytes(map(scalar, *(plane(x, tail) for x, tail in zip(axes, history))))
    delta = bytes((p - prev) % 256 for p, prev in zip(angles, b"\0" + angles))
    paired = bytearray(N)
    for start in range(0, N, 64):
        paired[start:start+64:2] = delta[start:start+32]
        paired[start+1:start+64:2] = delta[start+32:start+64]
    anchor = struct.pack("<HH", angles[-34], angles[-33])
    wire = paired + iq[:32] + anchor + iq[-28:]
    return wire, tuple(x[-32:] for x in axes)
