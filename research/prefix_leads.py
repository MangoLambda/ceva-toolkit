# SPDX-License-Identifier: AGPL-3.0-or-later
"""N3 01.00.0900 prefix and packet-shape leads for the offline inventory.

Counts refer to *unresolved* annotations from bllk-joined, including repeated
code. Confidence applies to the specific hypothesis, often only a layout.
A field match does not determine which main slot reads it. A continuation bit
in a retained three-cell packet is not a second operation by itself.
"""
import re


def _single(x):
    if 0x3800 <= x < 0x3C00:
        evidence = {
            0x3800: "65 of 192 packets contain CDED.",
            0x3801: "97 of 281 packets contain C7A9.",
            0x381F: "113 of 119 packets contain CDED. The full CDED D0FF 381F occurs at 0xF002.",
            0x3820: "57 of 70 packets contain C9D2. The known C9D6 compare uses 3820 for 32.",
            0x3BFC: "123 of 125 packets contain a C7xx or E7xx main.",
            0x3BFD: "All 100 packets contain a C7xx or E7xx main.",
            0x3BFE: "All 248 packets contain a C7xx or E7xx main.",
            0x3BFF: "134 of 136 packets contain a C7xx or E7xx main.",
        }.get(x, "787 of 795 3Bxx sites contain a C7xx or E7xx main." if x >= 0x3B00 else
              "946 of those packets have further short cells after this one.")
        return ("38xx-3Bxx extension",
                f"First short cell, possible 10-bit operand 0x{x & 1023:03X}. Owner unresolved.",
                "high", "All 1,911 occurrences are first in the short-cell area after main slots. " + evidence)
    if 0x3E01 <= x <= 0x3E07:
        return ("3E0x final cell", f"Probable small extension field {x & 7}. Exact consumer unknown.",
                "high", "All 346 sites are final cells and 331 have C7xx or E7xx mains. "
                "174 follow another short cell. Known vector stores use some 3E0x values.")
    if x == 0x3C89:
        return ("Paired loop-control lead",
                "Possible second loop-counter adjustment related to 3C81. Counter identity and arithmetic uncertain.",
                "medium", "At 0xBE6C and 0x17018 a unique 9E80 xxBF form occurs within three prior packets. "
                "Each immediately follows SQ.mov to lci0. Both have 3C81 two packets later, "
                "then 9C40 ending in 0F and later a decoded lci0 repeat.")
    if x in (0x3C3F, 0x3C5F, 0x3C7F):
        return ("3C short control lead", "Possible sequencer variant. Return behavior unresolved.",
                "low", "Shares low five bits with 3C1F ret. 13 of these 31 slots stand alone, "
                "including 3C7F at 0x10C0. No decoded repeat in the next nine packets.")
    if x in (0x3CE0, 0x3CF0):
        return ("3C short slot", "Independent short instruction candidate. Effect unresolved.",
                "medium", "9 of 18 sites are standalone. At 0xAD04 and 0xAD0A the two forms "
                "are separated by two NOPs. The forms differ in bit 4.")
    return None


def _move(v, w, tail=None):
    # The low fields match enc_mov32_d. Treat the proposed intervening length
    # as a hypothesis and keep any sign or zero extension unspecified.
    low = ((v & 1) << 10) | ((w >> 14) << 8) | (w & 255)
    reg = (w >> 8) & 15
    family = "S.mov immediate lead"
    if tail is None:
        if w == 0xD0FF:
            return (family, "Possible move to a0. A 381F extension would give low 21 bits 0xFFFF.",
                    "medium", "112 of 130 sites share 381F. At 0xF002 CDED D0FF 381F is a "
                    "complete packet. At 0x595C the two-cell form stands alone.")
        return (family, f"Possible a{reg} destination, low 11 immediate bits 0x{low:03X}.",
                "medium", "All 301 8DED bodies have the fixed bit 12 of the F8-prefixed S.mov layout. "
                "195 share a 38xx-3Bxx tail. Full operand and prefix ownership remain open.")
    value = ((tail & 1023) << 11) | low
    return (family, f"Possible move to a{reg}, low 21 bits 0x{value:X} if the extension supplies bits 20:11.",
            "medium", "All 60 CDEC/CDED three-cell forms have bit 12 set as in the long S.mov. "
            "At 0xEFFC and 0xF002 the two forms use different tails. Width and sign behavior unverified.")


def _long(v):
    main = v[2]
    if main in (0x9A00, 0x9A20):
        return ("F8 and 9A control lead", "Possible sequencer operand. Target and control effect unresolved.",
                "low", "15 unknown F8 forms use 9A00 or 9A20, including 0x1510. Known relative "
                "branch and call forms use different 9A selectors.")
    return ("F8-prefixed packet", f"Possible 32-bit prefix associated with {main:04X}. Body operation unresolved.",
            "medium", "112 unresolved four-cell F8 forms occupy complete packets. 85 begin F800. "
            "Known moves, transfers of control and vector permutations also use F8 prefixes.")


def _three(v, w, t):
    if t >> 8 == 0x3C:
        known = {0x3CA0: "NOP", 0x3C1F: "return", 0x3C81: "loop-adjustment candidate"}
        short = known.get(t, "short sequencer candidate")
        return ("Possible adjacent short operation",
                f"Test {v & 0xBFFF:04X} {w:04X} and a separate {t:04X} {short}.",
                "medium", "The scanner retains these three cells as one. Of 32 ending 3Cxx, "
                "11 end in the known NOP and four end in the known return cell.")
    if 0x3E00 <= t < 0x3F00:
        return ("Short final field", "Possible addressing or register selector. Direction and width unresolved.",
                "medium", "Of 28 retained three-cell packets ending 3Exx, 25 begin C7xx. "
                "The pinned vector-store encoder uses 3E00-3E03 for some base registers.")
    if not 0x3800 <= t < 0x3C00:
        return None
    if v in (0xCDEC, 0xCDED) and w & 0x1000:
        return _move(v, w, t)
    if v & 0xDFF9 == 0xC728:
        return ("C72x/E72x paired memory lead",
                "Possible mirrored LS0/LS1 addressing forms. Access size, direction and offset scale open.",
                "medium", "480 packets share C728/C72A/C72C/C72E or their E7 equivalents. "
                "442 have second-cell low bits 110 and 429 end in 3Bxx. First site 0x3082.")
    if v >> 8 in (0xC7, 0xE7):
        return ("C7xx/E7xx memory lead",
                "Possible load/store with extended operand. Lane count and direction unresolved.",
                "low", "Of 870 unresolved three-cell C7xx/E7xx forms, 838 end in 38xx or 3Bxx. "
                "Known C750 and E740 vector loads use a similar trailing field.")
    if v == 0xF3B4:
        return ("Extended SC.mov lead",
                f"Possible SC register {w & 31} with an extended immediate. Width unresolved.",
                "medium", "All 15 retained F3B4 three-cell forms reduce to SC.mov12 when "
                "the continuation bit and tail are removed. Example at 0x42C.")
    if v & 0xFFFC == 0xF390:
        return ("Extended SC.adds lead", "Possible scalar address addition with upper immediate bits in the tail.",
                "medium", "38 F390 bodies decode as SC.adds after stripping continuation and tail. "
                "The assembler warns F390-F393 consume shared 38xx immediate bits.")
    if v & 0xFFF0 == 0xC9D0:
        return ("C9Dx scalar compare lead", "Possible predicate or comparison with extended operand. Relation unknown.",
                "low", "15 C9D6 sites decode as cmp.eq with a short immediate. The unknown "
                "C9D2 subset has 51 sites, 32 with second-cell low byte 08.")
    if (v, w, t) == (0xD6AD, 0x0B19, 0x3860):
        return ("VA.vmpyxp neighbor", "Candidate multiplier variant. Tail bit 7 function unresolved.",
                "medium", "At 0x147FA this packet differs only in tail bit 7 from seven decoded "
                "D6AD 0B19 38E0 conjugate multiplies. Operand equivalence remains untested.")
    if v == 0xF699:
        return ("F699 extension lead", "Main body and varying short field. Possible register selector.",
                "low", "35 complete three-cell packets, starting at 0x11898. "
                "31 have second-cell low nibble C through F. This differs from the F6Cx prefix class.")
    return ("Main plus short field", f"Possible {v & 0xBFFF:04X} body with a 10-bit extension. Effect unresolved.",
            "low", "1,309 retained unresolved triples have a 38xx-3Bxx last cell. "
            "Unlike a multi-main bundle, the scanner keeps all three cells together.")


def prefix_hint(code: str):
    """Return (family, hypothesis, confidence, rationale), or None outside these leads."""
    if not re.fullmatch(r"[0-9A-F]{4}(?: [0-9A-F]{4}){0,3}", code):
        return None
    words = [int(s, 16) for s in code.split()]
    v = words[0]
    if len(words) == 1:
        return _single(v)
    if len(words) == 2:
        if v & 0xFFF0 == 0xB6C0:
            high = ((v & 15) << 6) | (words[1] >> 10)
            low = words[1] & 1023
            return ("F6Cx packed-prefix lead",
                    f"Two proposed 10-bit fields, 0x{high:03X} then 0x{low:03X}. Consumer assignment unverified.",
                    "medium", "All 1,056 B6Cx annotations come from F6Cx pairs across 953 packets. "
                    "103 packets contain two such pairs. High-first reconstruction matches "
                    "120 explicit add/subtract sites versus zero in reverse order.")
        if v == 0x8DED and words[1] & 0x1000:
            return _move(*words)
    if len(words) == 4 and v >> 8 == 0xF8:
        return _long(words)
    if len(words) == 3 and v >= 0xC000:
        return _three(*words)
    return None
