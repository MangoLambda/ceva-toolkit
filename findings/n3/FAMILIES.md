# N3 arithmetic families and packed extensions

The strongest result is a **candidate packet-layout rule**. It explains many apparently unknown slots as familiar operations. The independent arithmetic lead is a two-output pattern that repeatedly shares packets with these operations. We have no new hardware measurements.

## Where the missing extension words went

The ordinary scanner treats a leading `F6Cx` pair as another slot. In these vector bundles its 20 variable bits appear to hold two 10-bit extension payloads. Reading the high ten bits first, then the low ten bits, gives a consistent fit when paired with the main slots in order. [families.py](../../research/families.py) compares only the arithmetic families under study. It does not classify the other slots, replace the baseline decoder or send anything to the DSP.

| Family in the original scan | Packed order | Swapped order control | Prefix ownership ambiguous | Adjacent extension in a multi-tail packet |
|---|---:|---:|---:|---:|
| Two-cell `BFF2 Dxxx` resembling `VB.vaddsub16` | 177 | 36 | 2 | 11 |
| Two-cell `96A8…F` resembling `VA.vmpyxp` | 3 | 0 | 0 | 0 |
| Two-cell `96A0…7` with paired low nibbles | 130 | 0 | 1 | 2 |

Each row counts occurrences in main PMEM. The swapped column is a control over the same packets. Do not add it to the other columns. The existing scanner already called out the 11 adjacent add/subtract candidates. Slot names in this table use the decoder's normalized first cell, with the parallel bit removed.

Of 177 packed add/subtract candidates, **120** match a known three-cell encoding verbatim elsewhere, down to all four register selectors. **52** match even when reference packets containing `F6C` are excluded. Reversing the ten-bit halves gives 36 syntactically legal alternative assignments, but **none** match a direct reference. The 177 sites contain just 22 distinct reconstructed operations, so repetitions in shared routines limit statistical independence. The other 57 sites remain weaker leads. Two more cases need an extra immediate prefix and a scalar move to be associated before this rule works. Keep those separate.

The three candidate complex multiplies all match known encoder forms using a zero low nibble in the extension. The two known families pass full-length decode and re-encoding of the *reconstructed* operation. This validates its syntax. It does not validate extension ownership on the DSP, provide a measured speedup or justify using a new packet layout in the receiver.

### Highest-value remaining arithmetic lead

The `96A0…7` family differs from the established multiply prefix. Its second cell ends in C at 88 sites and E at 45. Under the proposed extension assignment, those correspond exactly to D and F in the trailing nibble. This resembles selecting adjacent output pairs (12 and 13, or 14 and 15) in the same register numbering used by the assembler. The payload also varies in bit 7. Two multi-tail cases expose the E/F relation directly. The pairing and group selection were derived from this corpus, so the fit is descriptive. It cannot establish a complex multiply, accumulation, precision, signedness, or whether one register is an implicit input. No unknown form is reassembled or simulated.

The association with two-cell `BFF2 Dxxx` is particularly useful. At 120 of the 133 sites both families appear in the same packet. Finding a second, independent corpus with the same output-pair relationship and explicit users of both results would test it more convincingly than collecting another occurrence in the same loop.

## Multiplier configuration

Two little-endian address tables at data offsets `0x4B80` and `0x4BB4` contain 13 and 17 pointers. Every target decodes as a write to `vps0` alongside a branch to the same address. Both table bases are loaded in the same routine. The data immediately following the second table identifies a Vps0 value error. This supports a mode selection function.

| Table | Index 0 | Other indices | What the evidence establishes |
|---|---:|---|---|
| First | 15 | 1–12 select 2, 3, 4, 5, then 8 through 15 | For those 12 entries the archived complex-product right shift equals 16 minus the table index. |
| Second | 16 | 1 selects 6. Indices 2–16 select modes 30 down to 16 | Selection order only. No shift direction, intermediate width or rounding for modes 17–30 follows from the pointers. |

Mode 16 appears at both ends of the second table. The first table also repeats its final value at index zero. There is no evidence for interpreting table indices as the raw caller argument without further control-flow analysis. In particular, previously observed zeros at modes 6 or 16 on aligned products are insufficient for adding zero-output rules to new operations. Blank shift cells in the exported CSV mean an unresolved or absent model.

## Lower-priority field and square leads

* All eight writes of field 0x88 to zero are followed six packets (28 bytes) later by a write of two. At the other 28 writes of two, field 0x86 is set to zero two packets later. At 27 of those 28 sites there is a decoded return within eight packets of the latter write. This strongly suggests shared setup and restoration conventions. It does not tell us whether the fields control arithmetic, lane layout or something else.
* Six of the nine `AF85` sites share a packet with `BFD0`. All seven `BFD0` instances have the same second word and immediately precede a `B680` form whose last nibble cycles C, D, E, F, C, D, E. Three `BF50` and one `BF90` variants with the same second word also precede this form, always ending in F. Variants differ at bits 6–7. A width modifier is plausible, but one short routine cannot resolve it. No semantic mapping is installed.
* Fourteen of 15 decoded `VA.vsqax` operations reassemble. The remaining output is in the `vo` bank, beyond the pinned encoder's accepted range. At nine sites a decoded `VB.vadd32` references the apparent destination 5, 6 or 9 packets later. Three writes of mode 6 and one of mode 29 precede `vsqax` by at most nine packets. All four `VA.vsqacx` forms reassemble. Two are followed by `VB.vaddint` within seven packets, with intervening unknowns. This supports prioritizing power and reduction work for sync detection. It does not prove the numerical formula or hardware latency.

## What the simulator can check

[check_packed.py](../../research/check_packed.py) selects only the 180 unambiguous syntactic matches to known forms in the packed layout hypothesis. It reassembles standalone instructions from register numbers. No original packet enters the simulator. All 22 distinct add/subtract operations, including 17 with a source reused as an output, and all three conjugate multiplies matched independent integer arithmetic. Each operation saw the Cartesian product of 16 directed values for each of four input halfwords. The 102,400 vector cases checked 6,160,384 result halfwords and also checked untouched registers. This covers wrapping arithmetic and Q15 floor at `vps0=1`. It leaves the extension assignment, other modes and physical timing open.

The [scanner](../../research/scan.py) uses the same [packet analysis](../../research/packet_forms.py) and preserves its original decode. For this input the exported 326 rows comprise 180 known-form matches, 130 unresolved pairs, three prefix ambiguities, two adjacent pairs and 11 adjacent add/subtract leads. They are annotations, with no change to the count of 26,462 unresolved slots in the baseline.

## Reproduce

See [reproduction instructions](../../research/README.md).
