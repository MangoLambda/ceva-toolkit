# SPDX-License-Identifier: AGPL-3.0-or-later
"""Curated mnemonic descriptions and synthetic example calls.

The integers in DJ_ROWS refer to physical lines in the pinned public
ceva-x-instructions.csv. A shared row can support multiple operations.
"""
DJ_ROWS = {
    "SC.mov": [2, 5, 6, 38], "S.mov": [3, 7, 36], "SC.adds": [4],
    "LS0.ld": [8, 9], "LS0.st": [10, 11, 12],
    "M0.add": [13, 14], "M0.sub": [13, 14], "M1.add": [15], "M1.sub": [15],
    "M0.mac": [16], "M0.mpy": [17, 18], "M0.abs": [19], "M0.neg": [19],
    "S.shift": [20, 21, 22], "S.and": [23], "S.or": [23], "S.xor": [23],
    "SC.cmpzs": [24], "S.cmp": [25], "SC.tsts": [26], "SQ.mov": [27],
    "SQ.bkrep": [28], "SQ.modlci": [29], "SQ.br": [30], "SQ.call": [31],
    "SQ.brr": [32], "SQ.callr": [32], "SQ.ret": [33], "LS0.push": [33],
    "LS0.pop": [33], "SQ.dint": [34], "SQ.eint": [34], "SQ.set": [35],
    "SQ.rst": [35], "SC.out": [37], "SC.in": [37],
    "VB.vadd16": [39], "VB.vsub16": [39], "VB.vadd32": [39], "VB.vsub32": [39],
    "VB.vand": [40], "VB.vxor": [40], "VB.vshift": [41], "VB.vlbf": [42],
    "VB.vmova": [43, 46], "VB.vfill": [44], "VB.vmovi": [45],
    "LS0.vlddw": [47], "LS0.vstdw": [48], "VA.vmpy": [49], "VA.vmpyxp": [50],
    "nop": [51], "halt": [52],
}

# The assembler abbreviates these forms in its listing.
ALIASES = {
    "SQ.ret": ["ret"], "LS0.push": ["push"], "LS0.pop": ["pop"],
    "SC.mov": ["SC.mov12"], "S.cmp": ["cmp.eq"],
}

# Text accepted by E420Z but missing a direct standalone OpenOFDM encoder.
TEXT_SAMPLES = {
    "LS0.push": ["LS0.push lr"], "LS0.pop": ["LS0.pop lr"],
    "SQ.brr": ["SQ.brr{t} 0x10", "SQ.brr{nt} 0x10,?prs0"],
    "SQ.callr": ["SQ.callr{t} 0x10"],
}

# Every effect describes a selected form in the pinned model, or explicitly
# identifies a source-only proposal when the model does not implement it.
OPS = {
    "nop": ("Spend one issue packet when used alone.", ["nop()"]),
    "halt": ("Stop the interpreter.", ["halt()"]),
    "S.mov": (
        "Copy an accumulator, materialize a 32-bit value or set modg. In the model 0x1B disables scalar store saturation.",
        ["mov_a_to_a(2, 1)", "mov32_d(123, 2)", "mov32_d(123, 2, unsigned=True)",
         "mov_modg(27)", "modg_nosat()"]),
    "SC.mov": (
        "Move a scalar, accumulator or immediate into a scalar register. The modp and modpb reads have fixed destinations.",
        ["mov32_r(12345, 1)", "mov12_r(123, 2)", "mov_r_r(1, 0)", "mov_d_to_r(2, 1)",
         "mov_a_to_sc(1, 's0')", "mov_modp()", "mov_modpb()"]),
    "SC.adds": (
        "Add an immediate to a scalar register. The short and long encodings have different immediate ranges.",
        ["adds_r(1, 2, 3)", "adds_r(1, 12, 3, force_2cell=True)"]),
    "SC.cmpzs": ("Compare a scalar with zero for equality or inequality and set a predicate.",
                 ["cmpzs(1, 'prs0')", "cmpzs(2, 'prg1', neq=True)"]),
    "S.cmp": ("Compare an accumulator against an immediate and set a predicate. The extended comparison has uncertain semantics.",
              ["cmp_eq_zero(1)", "cmp_eq_imm4(1, 3)", "cmp_eq_imm5(2, 17)", "cmp_eq_imm5(2, 17, slot1=True)"]),
    "SC.tsts": ("Copy one bit of a general register into prs0.", ["tsts_bit(1, 29)"]),
    "SC.lbf": ("Set a vector control or stride field. Only three fixed field and value pairs are supported by this encoder.",
               ["sc_lbf(1, 'vux')", "sc_lbf(12, 'stride0')", "sc_lbf(0, 'stride1')"]),
    "SC.in": ("Read a word from the modeled control register map.", ["cpm_in(1, 'g1')"]),
    "SC.out": ("Write a word to the modeled control register map.", ["cpm_out('r0', 2)"]),
    "M0.abs": ("Take the absolute value of a signed 32-bit accumulator.", ["abs(0, 1)"]),
    "M0.neg": ("Negate an accumulator modulo 2^32.", ["neg(0, 1)"]),
    "S.shift": ("Shift a 32-bit accumulator left for positive counts and right for negative counts. Right shifts select sign or zero fill.",
                ["shift(0, -1, 0)", "shift(1, 3, 2)", "shift(1, -3, 2, logical=True)"]),
    "SQ.mov": ("Load the low 16 bits of an accumulator into lci0. The sequencer requires extra input spacing.",
               ["sq_mov_lci0(1)"]),
    "SQ.bkrep": ("Repeat the following block through its designated final instruction. Check body length and the two tail packets.",
                 ["sq_bkrep(16)"]),
    "SQ.modlci": ("Replace lci0 with (2 × lci0 + 1) modulo 2^16.", ["sq_modlci()"]),
    "SQ.br": ("Branch to an absolute target, optionally under a predicate.", ["br_abs(16)", "br_abs(16, cc='pr1', taken=True)"]),
    "SQ.brr": ("Branch relative to the packet PC. A short branch to itself is a special stop case in the model.",
               ["br32(16)", "br_self_short()"]),
    "SQ.call": ("Save a return position and transfer to an absolute target.", ["call_abs(16)"]),
    "SQ.callr": ("Call a PC-relative target.", ["br32(16, is_call=True)"]),
    "SQ.ret": ("Return to the saved position. An empty return stack stops the model.", ["ret()"]),
    "SQ.dint": ("Clear the model's interrupt-enable flag.", ["dint()"]),
    "SQ.eint": ("Set the model's interrupt-enable flag.", ["eint()"]),
    "SQ.set": ("Set selected interrupt mask bits in the model.", ["set_imask()"]),
    "SQ.rst": ("Clear selected pending interrupt bits in the model.", ["rst_ipendt()"]),
    "LS0.push": ("Save the link register. The model skips the stack operation.", []),
    "LS0.pop": ("Restore the link register. The model skips the stack operation.", []),
    "LS0.vstdw": ("Store 16 words in vector unit order, with optional stride update. Some registers need a third cell.",
                  ["vstdw(0, 1)", "vstdw(3, 1, mode='s0')", "vstdw(0, 2, mode='s0', concat=True)"]),
    "VA.vmpyxp": (
        "Multiply 16 pairs of signed complex halfwords. The conj form conjugates B. Shift each combined component by vps0, then keep its low 16 bits. The real part is low.",
        ["va_vmpyxp(1, 2, 3, conj=False)", "va_vmpyxp_conj(1, 2, 3)"]),
    "VA.vmpy": ("Two element and halfword multiply forms are known. Lane selection and scaling need a model.",
                ["va_vmpy_vi1_vi2_vi4()", "va_vmpy_vi1_vi2_vi4(2, True)"]),
    "VA.vsqax": ("OpenOFDM proposes a per-lane complex squared magnitude. Scaling is unmodeled.", ["va_vsqax(0, 1)"]),
    "VA.vsqacx": ("OpenOFDM proposes accumulating a complex squared magnitude into an output vector.", ["va_vsqacx(0, 12)"]),
    "VB.vclr": ("OpenOFDM identifies a clear of an output vector.", ["vb_vclr(12)"]),
    "VB.vaddint": ("OpenOFDM identifies a horizontal sum into vo0. Reduction and overflow behavior need a model.",
                   ["vb_vaddint(0)"]),
    "VB.vfill": ("Broadcast one vector constant into 16 words.", ["vb_vfill(1, 4)"]),
    "VB.vmovi": ("Set a vector constant from a signed six-bit immediate.", ["vb_vmovi(-3, 1)"]),
    "VB.vmova": ("Move a0 into vc0 or transfer a group of accumulators into one half of vi4.",
                 ["vb_vmova_a0_vc0()", "vb_vmova_vu(0)", "vb_vmova_vu(1)"]),
    "VB.vlbf": ("Write an eight-bit vector mode field. Recording a mode value does not imply every arithmetic effect is modeled.",
                ["vlbf(1, 'vps0')", "vlbf(3, 'vmsn0')", "vlbf(15, 'vsatmod')", "vlbf(0, 'vrndv')", "vlbf(0, 'vrndx')"]),
    "VB.vaddsub16": ("Compute independent wrapping halfword sums and differences into two destinations.", ["vb_vaddsub16(0, 1, 2, 3)"]),
    "VB.vswasw": ("Compute A − jB and A + jB in paired complex halfwords, writing two destinations.", ["vb_vswasw(0, 1, 2, 3)"]),
    "VB.vtransdw": ("Rearrange words from four source registers into two destinations at the selected column and offset.",
                    ["vb_vtransdw(0, 1, 2, 3, 0, 4, 5)"]),
}

for unit in (0, 1):
    suffix = f", unit={unit})"
    OPS[f"LS{unit}.ld"] = (
        "Read a word or adjacent word pair into accumulators. Some forms update the address register.",
        [f"ldw(1, 2{suffix}", f"ldw(1, 2, unsigned=False{suffix}", f"ld2dw(1, 2{suffix}"]
        + ([] if unit else ["ldw_short(1, 2)"]))
    OPS[f"LS{unit}.st"] = (
        "Store a word or pair. Scalar accumulator stores depend on modg. Address update and predication vary by form.",
        [f"stw_2cell(2, 1{suffix}", f"st2dw(2, 1{suffix}"]
        + ([] if unit else ["stw(2, 1)", "stw_r(2, 1)", "stw_g(2, 1)", "stw_pred(1, 2, 'prs0', post_inc=True)"]))
    OPS[f"LS{unit}.vlddw"] = (
        "Load 16 words across both vector units or eight words into one half. Some forms update the pointer. A literal stride must be a multiple of 16 bytes.",
        [f"vlddw(1, 2{suffix}", f"vlddw(1, 2, mode='s0'{suffix}",
         f"vlddw(1, 2, vu=0{suffix}", f"vlddw(1, 2, imm=64{suffix}"])
    for op, action in (("add", "Add"), ("sub", "Subtract")):
        OPS[f"M{unit}.{op}"] = (
            f"{action} accumulator operands modulo 2^32." + ("" if unit else " The immediate form takes an unsigned byte."),
            [f"{op}(1, 2, 3{suffix}"] + ([] if unit else [f"{op}_imm(1, 42, 3)"]))
    OPS[f"M{unit}.mac"] = (
        "Accumulate a signed halfword product modulo 2^32. The model does not implement all sign modes.",
        [f"mac(0, False, 1, True, 2{suffix}"])
    OPS[f"M{unit}.mpy"] = (
        "Multiply two signed halfwords in the model." + ("" if unit else " The 2b form packs two signed byte products into one word."),
        [f"mpy(0, False, 1, True, 2{suffix}"] + ([] if unit else ["mpy2b(0, False, 1, False, 2)"]))

for op in ("and", "or", "xor"):
    OPS[f"S.{op}"] = (f"Apply bitwise {op.upper()} to the accumulator pair and update the second operand.", [f"{op}(1, 2)"])

for op, action in (("vadd16", "Add 32 halfword pairs modulo 2^16"), ("vsub16", "Subtract 32 halfword pairs modulo 2^16"),
                   ("vadd32", "Add 16 word pairs modulo 2^32"), ("vsub32", "Subtract 16 word pairs modulo 2^32"),
                   ("vand", "Apply bitwise AND to 16 pairs of words"), ("vxor", "Apply bitwise XOR to 16 pairs of words")):
    OPS[f"VB.{op}"] = (action + ". A second source numbered 8 or higher needs an extension cell.",
                       [f"vb_alu('{op}', 0, 1, 2)", f"vb_alu('{op}', 0, 9, 2)"])

for op, width in (("vshift", 32), ("vshiftw", 16)):
    OPS[f"VB.{op}"] = (f"Shift {width}-bit lanes using a vector constant. Negative counts shift right with sign or zero fill.",
                       [f"vb_{op}(1, 0, 2)", f"vb_{op}(1, 0, 2, logical=True)"])
