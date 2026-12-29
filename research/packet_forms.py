# SPDX-License-Identifier: AGPL-3.0-or-later
"""Structural extension evidence for arithmetic slots. No changes to simulator dispatch."""
from common import ca, cells


def _layout(packet):
    """Separate main slots, apparent extension pairs and remaining single cells."""
    raw = [int(x, 16) for x in packet.split()]
    if not raw or any(x < 0 or x > 65535 for x in raw):
        return None
    if raw[0] >> 8 == 0x3d:
        header = raw.pop(0)
        n = 2 * (header & 7)
        if len(raw) != n + 1 + ((header >> 3) & 7):
            return None
    else:
        if ca.packet_word_len(raw, 0) != len(raw):
            return None
        n = len(raw) & ~1
    pairs = list(zip(raw[:n:2], raw[1:n:2]))
    if not pairs:
        return None
    # Prefix ownership matters. A wider immediate may use a different slot
    # from the next pair of ten-bit fields. Flag the two special layouts.
    prefix = None
    if pairs[0][0] >> 8 == 0xf8 or pairs[0][0] == 0xfbff:
        prefix = pairs.pop(0)[0]
    ext = []
    while pairs and pairs[0][0] & 0xfff0 == 0xf6c0:
        v, w = pairs.pop(0)
        ext.extend([((v & 15) << 6) | (w >> 10), w & 1023])
    if not ext or len(ext)>4 or not pairs:
        return None
    if prefix is not None:
        v, w = pairs.pop(0)
        if not ((prefix == 0xfbff and v == 0xf3b4) or
                (prefix >> 8 == 0xf8 and v == 0xfff3 and w & 0xfe00 == 0x5200)):
            return None
    if len(pairs)<len(ext) or any(v & 0x8000 == 0 for v, _ in pairs):
        return None
    return pairs, ext, raw[n:], prefix


def _fit(v, w, payload):
    """Check one association against a fixed grammar. Never dispatch via simulator."""
    tail = 0x3800 | payload
    op = [v, w, tail]
    if v == 0xfff2 and w >> 12 == 13 and tail & 0xfff0 == 0x38e0:
        encoded = ca.enc_vb_vaddsub16((w>>8)&15, (w>>4)&15, w&15, tail&15)
        family = "VB.vaddsub16"
    elif v & 0xfff8 == 0xd6a8 and w & 0x70e0 == 0 and tail == 0x38e0:
        a, b, d = (v&7)*2+(w>>15), (w>>8)&15, w&15
        if max(a,b,d) >= 12:
            return None
        encoded = ca.enc_va_vmpyxp(a,b,d,conj=bool(w&16))
        family = "VA.vmpyxp"
    elif v & 0xfff8 == 0xd6a0 and w & 0x7010 == 0 and w & 15 in (12,14):
        # Empirical nibble pairing only. No hardware semantics assigned.
        if payload not in (0x6d,0x6f,0xed,0xef) or payload&15 != (w&15)+1:
            return None
        return "96A_pair",f"observed low nibbles {w&15:X}/{payload&15:X}",False
    else:
        return None
    desc, size = ca.decode_one(op,0,0)
    if encoded != op or size != len(op) or not desc.strip().startswith(family):
        return None
    return family,desc.strip(),True


def extension_fits(packet, *, reverse=False):
    """Return static hypotheses only. Reverse is a negative control for pair order."""
    layout = _layout(packet)
    if not layout:
        return []
    pairs, ext, tails, prefix = layout
    fits = []
    for j,(v,w) in enumerate(pairs):
        if j < len(ext):
            value = ext[j ^ int(reverse)]
            source = "prefix_ambiguous" if prefix is not None else "packed"
        elif j == len(pairs)-1 and len(tails)>1 and tails[0]&0xfc00 == 0x3800:
            value = tails[0]&1023
            source = "adjacent"
        else:
            continue
        found = _fit(v,w,value)
        if found:
            family,desc,roundtrip = found
            fits.append(dict(family=family, source=source, observed=cells([v,w]),
                             inferred=cells([v,w,0x3800|value]), description=desc,
                             roundtrip=roundtrip))
    return fits
