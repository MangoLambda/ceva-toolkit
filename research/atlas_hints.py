# SPDX-License-Identifier: AGPL-3.0-or-later
"""N3-only structural leads. No entry here defines executable semantics."""
from prefix_leads import prefix_hint
from scalar_leads import scalar_hint


def rare_hint(code):
    v=int(code[:4],16)
    if 0x6000<=v<=0x6fff:
        return ("Compact predicate producer",f"Likely comparison feeding pr{(v>>11)&1}. Test low fields {v&15} and {(v>>4)&15} as operands. Relation unconfirmed.",
                "high","43 of 56 sites have a decoded conditional branch three packets later. In all 43, bit 11 predicts its predicate (27 pr0 and 16 pr1). "
                "There is only one such branch at each of distances two and four, neither agreeing. X1622 suggests comparison, but its predicate names differ.")
    if 0x7000<=v<=0x7fff:
        return ("Short predicate lead",f"Possible immediate compare with operand field {v&15} and immediate field {(v>>4)&15}.",
                "low","The other profile suggests compare-immediate. These four sites lack the consistent three-packet predicate relationship observed for 6xxx.")
    if v==0xab85:
        return ("7Bxx vector sequence","Likely a companion to the vector setup, possibly selecting lane F.",
                "low","All three share a packet with BFF4 0200 or 0201, and occur either with B680 221F or one packet later.")
    if v in (0xa20,0xa31):
        return ("Short register transfer",f"Possible move using register fields {v&15} and {(v>>4)&15}. Direction unknown.",
                "low","0A20 and 0A31 immediately follow setup of r2 and r3 at 0x6B2C. Both nibbles increment together. A different CEVA profile suggests a move.")
    if v in (0xd0c,0xdfc):
        return ("Short shift lead","Possible logical shift on a shared register, with a varying shift amount.",
                "low","Both have the same low nibble and occur around B3C8 at 0x6B3C. The other profile suggests a shift, with no local output proof.")
    if v in (0x2840,0x2a2a,0x2b2a,0x2bfe):
        return ("Compact logic lead",f"Possible bitwise result from fields {v&15} and {(v>>4)&15}.",
                "low","Each is a short member of a multi-slot packet. 2A2A and 2B2A share low fields and accompany the same pop form. The external profile suggests logic.")
    if v in (0x2f30,0x2f12):
        if v==0x2f30:
            return ("Loader operand lead","Possible scalar operand preparation involving fields 3 and 0.",
                    "unknown","Both sites are in the loader with an adjacent or parallel right shift of a7 into a2. One coincides with a branch and one with loop setup. No arithmetic effect can be separated.")
        return ("Scalar operand lead","Possible short operand preparation before a counted loop, fields 1 and 2.",
                "unknown","Only one site, after an address addition at 0x1B68C and two packets before an lci0 write. No repeated mapping to distinguish the operation.")
    if v==0x97d4:
        return ("97D4 paired-result lead","Possible second variant with output pair v12 and v13.",
                "medium","Both sites at 0x825E and 0x82E4 follow BFF2 D011 in the same packet. F6C3 906D supplies a second proposed 06D payload. The C/D nibble pattern also occurs in the larger 96A family.")
    if v==0x97d1:
        return ("97D1 vector lead","Possible vector operand preparation with low selector E.",
                "low","A single standalone site follows a VB.vmova by three packets and precedes LS1.vlddw by two. There is no corroborating packed result field.")
    if v==0x9810:
        return ("Pre-call setup","Possible argument or control preparation. The low seven bits remain set.",
                "low","Both forms immediately precede SQ.call and S.mov a8 to a0 in the same following packet. Targets differ.")
    if v==0x9830:
        return ("98xx control lead","Possible test or operand transfer alongside a memory access.",
                "unknown","At 0x284FA this occurs after several related C728 forms, two packets before a comparison-shaped C9D5. The low bits resemble the 9810 form but the pre-call pattern is missing.")
    if v==0xae83:
        return ("AE83 extension lead","Possible common 3860 extension with variable register selectors.",
                "medium","Three sites begin F6C1 83xx, whose first 10-bit payload is 060. The remaining site at 0x16764 ends in 3860 immediately after the EE83 body. All four are in the same small block.")


def vector_hint(code):
    vals=[int(v,16) for v in code.split()]
    if len(vals)!=2:
        return
    v,w=vals
    if v&0xfff8==0x96a0:
        return ("96A paired registers",
                f"Two-output vector candidate. Test v{w&15} and v{(w&15)+1} as a pair. Product, accumulation and width remain open.",
                "medium","All 133 second cells end in C or E. The associated extension hypothesis gives D or F respectively. "
                "120 share their packet with a dual add/subtract body. These cases cluster in one region and are correlated.")
    if v&0xfff8==0x96a8:
        return ("VA complex product body","Possible VA.vmpyxp with a separated extension. Check conjugation in the proposed full form.",
                "medium","The standalone form ends in 38E0. The main slot alone lacks that required tail.")
    if v==0xbff2 and w>>12==13:
        return ("VB dual arithmetic body",f"Likely add/subtract of v{(w>>8)&15} and v{(w>>4)&15}. Check sum v{w&15} and the difference register in the extension.",
                "medium","The D selector and three nibbles match the dual-output assembler. 120 of 177 ordinary packed fits recur explicitly, zero with reversed field order.")
    if v==0xaf85 or v in (0xbf50,0xbf90,0xbfd0) or (v==0xb680 and w&0xfff0==0x2210):
        return ("7Bxx vector sequence",f"Possible lane or result selection in a vector pipeline. Low nibble {w&15:X}. Width and arithmetic are open.",
                "low","Six of nine AF85 sites share a packet with BFD0. Each BFD0 is followed by B680 with low nibbles cycling C through F. "
                "BF50 and BF90 variants also precede that form. Compare the loop at 0x7B50.")
    if v==0xbff4:
        return ("VB control or transfer",f"Possible vector control transfer with selector 0x{w>>8:02X}. No direction established.",
                "low","Known BFF4 forms include immediate constants and scalar transfers. This form is outside their verified operand masks. "
                "At 0x214CC a related form occurs two packets before a known scalar transfer to vc0.")
    if v==0xb600:
        return ("B600 selector",f"Possible setup for a recurring vector block. Low selector {w&3}.",
                "low","The 4000–4003 values recur around vector loads, including 0x81C8. The isolated 0010 shape may be unrelated. "
                "Unlike B6Cx this form has no established two-field interpretation.")
    if v&0xfff8==0x9680:
        return ("96xx vector lead",f"Candidate vector calculation, with low register-like nibble {w&15:X}.",
                "low","The high field is close to recognized VA products. The selector differs from 96A8 and the 96A0 paired family. "
                "Closeness alone cannot identify a multiply.")
    if v>>8==0xbf or v>>8==0xaf:
        return (f"{v:04X} vector lead",f"Possible vector-unit slot, secondary field 0x{w:04X}. Exact operator unresolved.",
                "low","Nearby encoding space contains known vector arithmetic, permutations and transfers. This spelling fails their full operand masks. "
                "Use the actual packet neighbors below to distinguish a control write from arithmetic.")
    if v in (0xb698,0xb699,0xb69e):
        return ("B69x operand lead",f"Candidate extended result or operand selector. Low nibble {w&15:X}.",
                "low","Compare the 35 three-cell F699 shapes. The similar body alone cannot establish the extension or its use.")
    return None


def infer(kind, code, sites, fits, neighbors, stats, lookup):
    # Return the claim and the confidence IN THAT CLAIM, never an estimate of
    # the likelihood that a sequence is usable in a running receiver.
    if kind=="placeholder":
        field,imm=code[5:7],code[7:9]
        msg={"86":"A zero write often follows field 88 being set to two. This resembles a shared restoration convention.",
             "88":"All eight zero writes are followed by a write of two six packets later. 27 of 28 paired restorations have a nearby return."}
        return ("Field",f"VB.vlbf field {field}",f"Write 0x{imm} to unnamed vector field 0x{field}. Possible mode or configuration selector.",
                "medium" if field in msg else "low",msg.get(field,"The opcode has the established VB.vlbf field/immediate split. No name or numerical effect for this selector appears in the checked tables."))
    if kind=="unassigned_prefix":
        return ("Orphan prefix","F8 unassigned prefix",f"Potential upper immediate or permutation payload {code}. The consumer is missing from this split.",
                "medium","The raw packet begins with F8 after any header. No normalized slot retained this prefix. Known four-cell forms use this position for high operand bits.")
    if kind=="hypothesis":
        return ("Loop","3C81 loop adjustment","Likely SQ.modlci subtracting one from lci0. Confirm arithmetic independently.",
                "high",f"OpenDJI proposed this interpretation. Of 180 sites, {stats['loop']} have an lci0 operation within three packets. "
                "The X1622 table agrees with the proposed operation and the N3 assembler knows a different 3C84 loop adjustment.")
    if lookup:
        name,origin,reason=lookup
        return ("Public match","Public form",name,"high",origin+". "+reason)
    if fits and any(".vlddw" in hit[1] for hit in fits):
        return ("Reconstruction","Vector load with stride",
                "Possible immediate-stride vector load. The destination and offset depend on the tail assignment at each site.",
                "medium","The proposed complete form decodes and re-encodes exactly with the public vlddw encoder. A free 10-bit field permits many strides, so matching syntax alone is weak evidence for its ownership.")
    hint=vector_hint(code) or prefix_hint(code) or scalar_hint(code) or rare_hint(code)
    if hint:
        fam,guess,conf,why=hint
        tag="Candidate"
        if code.startswith(("B6C","38","39","3A","3B","3E0")) and (len(code)==4 or code.startswith("B6C")):
            tag="Fragment"
        elif fits and not code.startswith(("96A0","96A1","96A2","96A3","96A4","96A5","96A6","96A7")):
            tag="Reconstruction"
        if conf=="unknown":
            tag="Unresolved"
        return (tag,fam,guess,conf,why)
    nearby=neighbors.most_common(1)
    context=nearby[0][0] if nearby else ""
    if context and context.startswith(("VA.","VB.","LS0.v","LS1.v")):
        role="Possible operand preparation or result handling in a vector block."
    elif context and context.startswith(("SQ.","ret","pop","push")):
        role="Possible scalar setup or cleanup near control flow."
    elif context and context.startswith(("LS","SC.")):
        role="Possible data movement or address preparation."
    else:
        role="Possible independent instruction." if stats["alone"] else "Possible companion slot or extension."
    return ("Unresolved",code[:4]+" unassigned",role+" No specific operation can be assigned.",
            "unknown","Only the framing and nearby packets support this suggestion. No reliable operand partition or independent role is available.")
