# SPDX-License-Identifier: AGPL-3.0-or-later
"""Static family hints for the unresolved N3 01.00.0900 scalar and LS slots.

Pass normalized scanner cells to scalar_hint after ordinary decoding failed.
Confidence refers to the named role or field layout. An operation, numerical
behavior or exact register is only a hypothesis. Counts are occurrences or
eligible slot pairs in linear packet order, including both PMEM sections.
The optional command line checks selected counts against the local specimen.
No import-time dependencies on the image, SDK, database or simulator.
"""
import re


def _sc(n):
    return (f"r{n}" if n < 8 else f"g{n-8}" if n < 16 else
            f"modu{n-16}" if n < 20 else f"s{n-24}" if 24 <= n <= 27 else
            {22: "mod4", 23: "mod3", 28: "mod0", 29: "mod1", 30: "mod2",
             31: "sp"}.get(n, f"sc{n}"))


def _short(w):
    hi, x, y = w >> 8, w & 15, (w >> 4) & 15
    if 0 < w < 0x800 and w & 0x88:
        return ("SC short address arithmetic", f"Possible small add on {_sc(x)} and {_sc(y)}, field {hi}",
                "low", "128 sites extend the short SC.adds pattern into high register fields. "
                "The pinned form requires bits 7 and 3 clear, so a different operator is possible.")
    if hi == 0x08:
        return ("SC short test", f"Possible predicate operation on {_sc(x)}, selector {y}",
                "low", "218 of 229 sites have selector 0 or 8. The neighboring 09xx tests zero. "
                "The condition and destination are open.")
    if hi == 0x16 and x == 0:
        return ("Short scalar single field", f"Possible accumulator operation on a{y}",
                "medium", "406 of 406 sites end in zero and the other nibble spans all 16 values. "
                "159 lie within two packets of a call. No particular value or flag effect follows.")
    if hi in (0x12, 0x15, 0x18, 0x1c, 0x1d, 0x1f):
        return ("Short scalar arithmetic", f"Candidate fields {x} and {y} in the S unit region",
                "low", "Nearby 13xx, 17xx, 19xx and 1Exx use two accumulator fields. "
                "The 1Axx shift instead uses one nibble as an immediate.")
    if 0x20 <= hi <= 0x27:
        return ("Compact scalar data operation", f"Variable fields {x} and {y}, operator unresolved",
                "low", "20xx has 315 sites and both nibbles span 0 to 15. "
                "Shared register layout for nearby classes is tentative.")
    if hi in (0x5c, 0x5d):
        if w in (0x5c90, 0x5c10):
            return None
        if y in (0, 8) and hi == 0x5c:
            return ("LS0 stack register transfer", f"Candidate {'save' if y else 'restore'} of register field {x}",
                    "medium", "5C90 and 5C10 save and restore LR. The 5C89, 5C8A, 5C8B order at "
                    "0x4294 reverses at 0x4512 with bit 7 clear. 48 of 65 5C0x sites have a return within eight packets.")
        if y == 11 and hi == 0x5c:
            return ("LS0 stack or argument transfer", f"Possible argument save with bank selector 3 and slot {x}",
                    "low", "361 of 758 sites are within two packets of calls. No matching 5C3x "
                    "restore was found among unresolved slots, so symmetry with push/pop is uncertain.")
        return ("LS0 compact transfer candidate", f"Control field {y}, low selector {x}",
                "low", "The 5Cxx block contains confirmed stack accesses. Neighboring encodings may "
                "select different register banks or addressing modes.")
    if 0x4000 <= w < 0x5000:
        tag = w & 0xfe00
        if tag in (0x4200,0x4800) and not w & 0x80:
            return None
        match = {0x4000:"60/102", 0x4400:"18/25", 0x4600:"10/15", 0x4a00:"36/46"}.get(tag)
        ptr = (w >> 3) & 7
        data = ((w >> 5) & 8) | (w & 7)
        if match:
            return ("LS0 compact memory access", f"Candidate pointer r{ptr}, data field {data}, variant {(w>>6)&3}",
                    "medium", f"For this two-page class, {match} SC.mov or SC.adds register destinations "
                    "two packets earlier match bits 5..3. Decoded 42xx and 48xx use this pointer. Width is open.")
        return ("LS0 compact memory variant", f"Possible r{ptr} pointer and data field {data}",
                "low", "Bits 5..3 match the existing compact load/store layout by analogy. Bit 7 is outside its mask.")
    if 0x5000 <= w <= 0x57ff or hi in (0x5e,0x5f):
        return ("Compact LS candidate", f"Possible memory transfer with pointer field {(w>>3)&7}",
                "low", "Compact 42xx/48xx and 5Exx/5Fxx use bits 5..3 as the pointer. "
                "Only 5/11 and 2/12 eligible 50–53 and 54–57 pairs match earlier address setup.")
    return None


def _control(w, v):
    lo, mid, upper = v & 31, (v >> 5) & 31, (v >> 10) & 31
    if w == 0xb3e8:
        return ("SC register transfer", f"Possible transfer between {_sc(mid)} and {_sc(lo)}",
                "high", "All 306 payloads fit two five-bit selectors. 296 cross the general/special "
                "register boundary and 229 have the reversed pair elsewhere. Direction remains open.")
    if w == 0xb3ec:
        return ("SC special register transfer", f"Possible special selector {lo} and {_sc(mid)}",
                "medium", "The decoded B3EC 000D and 0031 move modp and modpb to r0 and r1. "
                "Other special-register numbers have no verified mapping here.")
    if w in (0xb3c8,0xb3c9,0xb3cb):
        reason = {
            0xb3c8: "35/44 decoded load/store pointer pairs match bits 14..10 two packets later, "
                    "versus 0/18 at one packet and 5/31 at three.",
            0xb3c9: "The angle study finds 102/103 matching pointer-shaped pairs at distance two. "
                    "77/86 prior SC.mov destinations in r/g match the low field.",
            0xb3cb: "38/43 decoded load/store pointers match two packets later, versus 0/9 at one "
                    "and 3/26 at three. 77/85 earlier SC.mov destinations in r/g match the low field.",
        }[w]
        return ("SC indexed address formation",
                f"Inputs may be {_sc(lo)} and {_sc(mid)}, candidate result {_sc(upper)}, top bit {v>>15}",
                "high", reason + " Operator and scaling remain open.")
    if w == 0xb3c0:
        return ("SC register arithmetic", f"Probable input {_sc(lo)}, other fields {mid} and {upper}",
                "medium", "51/56 r/g destinations from SC.mov two packets earlier match the low field. "
                "There are only three eligible decoded pointer uses two packets later.")
    if 0xb391 <= w <= 0xb397:
        early = w <= 0xb393
        return ("SC displacement candidate", f"Possible {_sc(lo)} to {_sc(mid)} address calculation, "
                f"upper operand bits {v>>10}, variant {w & 7}",
                "high" if early else "low",
                ("117/122 decoded memory pointers two packets later match bits 9..5. "
                 "At distances one and three the matches are 0/8 and 8/20. "
                 if early else "Only 2/8 decoded memory pointers match at distance two for B394–7. ") +
                "B390 is SC.adds. Sign, scale and extension fields remain open.")
    if w == 0xb3d4:
        return ("SC bit test variant", f"Possible test of bit {mid} in register field {lo}, condition field {upper}",
                "medium", "B3D4 with a narrower operand mask is a decoded SC.tsts bit test. "
                "Other condition selectors need confirmation.")
    if 0xb000 <= w <= 0xb3ff:
        return ("SC operation candidate", f"Control or address unit variant, five-bit fields {lo} and {mid}",
                "low", "B3xx has decoded address arithmetic and scalar moves. The hypothesis extends "
                "the selector space to adjacent classes. Register roles and predicate are uncertain.")
    return None


def _memory(w, v):
    unit, op, sel = "LS1" if w & 0x2000 else "LS0", w & 255, (w >> 8) & 7
    p = (v >> 3) & 7
    if w == 0x8737 and v == 0xe01e:
        return ("LS0 frame restoration", "Probable stack or frame teardown before restoring LR",
                "high", "310 of 317 sites precede pop lr by one or two packets. At 0x474 the next "
                "instructions are pop lr and ret. Exact registers and memory effects remain open.")
    if w == 0x873a and v in (0x49e6,0x69e6):
        matches = "172/185" if v == 0x49e6 else "35/36"
        return ("LS0 frame setup", "Probable stack or frame allocation near saving LR",
                "high", f"{matches} sites have push lr in the same or previous packet. "
                "At 0x416 the 49E6 form follows push lr. The size and saved registers are unresolved.")
    if w & 0xdfc0 == 0x8740 and v & 0x7fc7 == 0x4000:
        dst = ((w >> 3) & 7)*4 + (w & 1)*2 + (v >> 15)
        if dst < 12:
            return (unit+" vector load main cells", f"Possible vlddw from r{p} to vi{dst}, stride low bits {(w>>1)&3}",
                    "high", "348 sites match the first two normalized cells of the known immediate-stride "
                    "vector load. The remaining stride bits require a separately assigned extension.")
    if op in (0x28,0x2a,0x2c,0x2e):
        return (unit+" memory operation", f"Addressing variant {op:02X}, low selector {v&7}, middle field {(v>>5)&15}",
                "medium" if v & 7 == 6 else "low",
                "The 8728 and A728 groups end in binary 110 at 485/486 sites. 872C and A72C "
                "do so at 295/295 sites. 2A and 2E also have other endings. The pointer location may differ from 8720.")
    if op in (0x20,0x38):
        return (unit+" transfer variant",
                f"Possible {'read' if op == 0x20 else 'write'} via r{p}, selector {sel}, data field {(v>>9)&15}",
                "medium" if v & 7 in (2,6) else "low",
                "Known 8720 and 8738 forms place the base in bits 5..3. The 8738–3F and A738–3F "
                "region has 34/52 matching SC address setups two packets earlier. Width and qualifiers remain unresolved.")
    if op < 0x40:
        return (unit+" scalar transfer candidate",
                f"Possible pointer field {p}, addressing class {op:02X}, condition field {sel}",
                "low", "Shares the unit bit and address region with 8720/A720 and 8738/A738. "
                "Other classes may encode immediate offsets or implicit stack registers.")
    return (unit+" wide transfer candidate",
            f"Possible memory operation, class {op:02X}, pointer field {p}, selector {sel}",
            "low", "876x/A76x and 87Fx/A7Fx have decoded vector loads, while 87Cx contains stores. "
            "Direction, number of lanes and extension assignment remain open for this variant.")


def _long(w, v):
    if w & 0xd800 == 0x8000:
        return _memory(w, v)
    if w in (0x8dec,0x8ded) and v & 0x1000:
        low = (w&1)<<10 | (v>>14)<<8 | v&255
        return ("S immediate move payload", f"Candidate S.mov to a{(v>>8)&15}, low 11 bits 0x{low:03X}, u={(v>>13)&1}",
                "high", "937/937 unresolved 8DEC/D sites including the repeated D0FF form have bit 12 set. "
                "These are payload fields of a known prefixed move. A missing or shared prefix can change the value.")
    if w == 0x8fea:
        return ("Scalar parameter setup candidate", f"Possible argument or constant operation, field {(v>>8)&15}",
                "medium" if v == 0xf141 else "low",
                ("All 95 F141 instances share a packet with DB70 and CDED D0FF. "
                 if v == 0xf141 else "428 of 663 8FEA sites occur within two packets of a decoded call. ") +
                "Repetition around one call target can inflate the association. No numerical operation is established.")
    if w in (0x8df4,0x8fc8):
        why = ("97/268 reuse the low nibble in bits 11..8. Top field is 0 or 1."
               if w == 0x8df4 else "Only 3/244 reuse the low nibble in bits 11..8. Top field is 4, 8, C or D.")
        return ("Scalar two-field transform", f"Possible fields a{v&15} and a{(v>>8)&15} with variant {v>>12:X}",
                "medium", "Bits 7..4 are zero at all 268 8DF4 and 244 8FC8 sites. "+why+" Direction is open.")
    if w == 0x8df6:
        return ("Scalar state transfer candidate", f"Possible state selector {v&255} and accumulator field {(v>>8)&15}",
                "medium", "At 0x7D66, 0x7D6E and 0x7D76 the 8000, 8001, 8002 forms each precede an "
                "a0 store by two packets. No particular special register or side effect follows.")
    if w in (0x8dde,0x8dcb,0x8dcc,0x8fde,0x8fcc):
        return ("Scalar arithmetic or bit operation", f"Potential fields {v&15}, {(v>>4)&15}, {(v>>8)&15}, mode {v>>12:X}",
                "low", "8DCE is a known scalar shift. 148/193 unresolved 8DDE forms share upper nibble 4. "
                "The layout also permits immediate or predicate fields.")
    if 0x8800 <= w < 0x8c00:
        unit = (w>>9)&1
        return (f"M{unit} scalar arithmetic candidate",
                f"Potential accumulator fields {v&15}, {(v>>4)&15}, {(v>>8)&15}",
                "low", ("All 70 instances of 89D2 0000 have a 38xx cell nearby in the packet. "
                        if w == 0x89d2 and v == 0 else "") +
                "Known 89CC/8BCC and 89D8/8BD8 forms select MAC and multiply units. "
                "Neighboring codes may instead use immediate operands or non-multiply arithmetic.")
    if 0x8c00 <= w < 0x9000:
        return ("S scalar operation candidate", f"Possible accumulator fields {v&15} and {(v>>8)&15}",
                "low", "8DCE uses these source and destination fields for a shift. "
                "This wider class includes unrelated operations and may select conditions.")
    if w in (0x9c01,0x9c03,0x9c06):
        detail = {0x9c01:"A NOP follows all 28 cases. At 0x420 and 0x43A a post-increment store comes next.",
                  0x9c03:"19/24 cases follow a decoded lci0 reference within eight packets.",
                  0x9c06:"27/30 cases follow a decoded lci0 reference within eight packets."}
        return ("SQ short repeat candidate", f"Possible repeat control, variant {w&15}, payload 0x{v:X}",
                "medium", detail[w]+" The known 9C40 block repeat is nearby in encoding space. Count and delay rules remain unknown.")
    if w == 0x9800:
        return ("Auxiliary register operation", f"Possible low register selector {v&7}, upper field {v>>8}",
                "low", "69/89 sites are bundled. At 0x124E the low field 6 follows r6 setup and at "
                "0x450 field 2 occurs beside g2 setup. This cannot establish the unit, bank or direction.")
    if 0x9a00 <= w < 0xa000:
        return ("SQ control candidate", f"Possible sequencer operation, class {w>>6&127:X}",
                "low", "Known 9A/9B branches, 9C loop control and 9E register moves share this region. "
                "The current evidence cannot establish a branch or its target.")
    if 0xb000 <= w < 0xb400:
        return _control(w, v)
    if w >> 8 in (0xb8,0xb9,0xbb):
        return ("Bundle prefix candidate", f"Physical cell may be {w|0x4000:04X} before normalization",
                "high" if w>>8==0xb8 else "medium",
                "All 390 B8/B9/BB sites appear physically as F8/F9/FB with a continuation bit. "
                "F8 is a known prefix. F9 and FB remain candidates. Check ownership before counting operations.")
    if w == 0xb600:
        return ("Vector-adjacent bundle control", f"Possible mode or packet qualifier, field {v:04X}",
                "low", "80/106 instances lie within one packet of decoded VA or VB operations. "
                "The payload 4000 occurs 76 times. Adjacency alone cannot assign a unit.")
    if w == 0xb780:
        return ("Scalar bundle qualifier candidate", f"Possible modifier with payload 0x{v:04X}",
                "low", "All 56 sites share a packet with another slot. 39 contain an 8D/8E/8F form. "
                "At 0x5FC and 0x628 the same pair precedes an interrupt enable sequence.")
    if w >> 8 in (0xb5,0xbd):
        return ("Parallel arithmetic candidate", f"Possible scalar suboperation with class {w&255:02X}",
                "low", "At 0xB43A the BDDA and B5C8 slots share a packet with 8BDA and 89C6. "
                "Similar low bytes motivate a comparison with M units, without proving operation or operands.")
    return None


def scalar_hint(code: str):
    """Return (family, hypothesis, confidence, rationale), or None outside our evidence."""
    if not isinstance(code, str) or not re.fullmatch(r"[0-9A-F]{4}( [0-9A-F]{4})?", code):
        return None
    if code.startswith(("B6C", "BFF", "BF5", "AF85", "96A", "8DED D0FF")):
        return None
    w = int(code[:4], 16)
    if w >= 0xc000 or 0x3600 <= w < 0x4000:
        return None
    if w < 0x8000:
        return _short(w) if len(code) == 4 else None
    return _long(w,int(code[5:],16)) if len(code) == 9 else None


def verify(image):
    """Recompute selected controls against the exact N3 corpus, never executing it."""
    from collections import Counter
    from common import ca, cells, require, sha
    from scan import survey
    from stock_report import N3

    raw = image.read_bytes()
    require(sha(raw) == N3, "Expected the N3 01.00.0900 plaintext")
    stats = Counter()
    scopes = {}

    def inspect(origin, words, packets):
        def near(i, start, end):
            for _, _, slots in packets[max(0,i+start):i+end+1]:
                for (_, text), _ in slots:
                    yield text

        for i, (_, packet, slots) in enumerate(packets):
            for (kind, _), op in slots:
                if kind != "unresolved":
                    continue
                code = cells(op)
                hint = scalar_hint(code)
                if not hint:
                    continue
                require(len(hint)==4 and all(isinstance(x,str) and x for x in hint)
                        and hint[2] in {"high","medium","low","unknown"}, "Invalid family annotation")
                scopes[code] = hint[2]
                stats["sites"] += 1
                if code == "8737 E01E":
                    stats["pop"] += any(t.startswith("pop") for t in near(i,1,2))
                if code == "873A 49E6":
                    stats["push"] += any(t.startswith("push") for t in near(i,-1,0))
                if code.startswith(("B8","B9","BB")):
                    require(f"{op[0]|0x4000:04X} {op[1]:04X}" in packet, "Prefix control failed")
                    stats["prefix"] += 1
                if hint[0].endswith("vector load main cells"):
                    a, b = op
                    reg = ((a>>3)&7)*4 + (a&1)*2 + (b>>15)
                    ref = ca.enc_vlddw((b>>3)&7, reg, imm=16*((a>>1)&3), unit=(a>>13)&1)
                    require(ref[:2] == [a|0x4000, b], "Immediate-stride load mismatch")
                    stats["vector_load"] += 1
                if op[0] in (0xb3c8, 0xb3cb) or 0xb391 <= op[0] <= 0xb393:
                    k = code[:4] if op[0] >= 0xb3c8 else "B391-3"
                    dest = (op[1] >> (10 if k != "B391-3" else 5)) & 31
                    for gap in (1,2,3):
                        for text in near(i,gap,gap):
                            if text.startswith(("LS0.", "LS1.")):
                                ptr = re.search(r"\((r[0-7])\)", text)
                                if ptr:
                                    stats[f"{k} gap {gap} pairs"] += 1
                                    stats[f"{k} gap {gap} matches"] += ca.SC_REGS[ptr[1]] == dest

    survey(raw, "bllk-joined", on_section=inspect)
    for k, expected in {"pop":310,"push":172,"prefix":390,"vector_load":348}.items():
        require(stats[k] == expected, f"{k} count changed")
    for k, controls in {"B3C8": [(0,18),(35,44),(5,31)], "B3CB": [(0,9),(38,43),(3,26)],
                        "B391-3": [(0,8),(117,122),(8,20)]}.items():
        for d, expected in enumerate(controls,1):
            require(tuple(stats[f"{k} gap {d} {key}"] for key in ("matches","pairs")) == expected,
                    f"Address pairing changed for {k} at distance {d}")
    return {"distinct": len(scopes),"confidence": dict(Counter(scopes.values())),"checks": dict(stats)}


if __name__ == "__main__":
    import argparse
    import json
    from pathlib import Path
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    print(json.dumps(verify(parser.parse_args().image), indent=2))
