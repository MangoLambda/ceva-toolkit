# N3 01.00.0900 DSP survey

The supplied `out_doc/dsp_bllk.bin` matches the [OpenDJI N3 plaintext](https://github.com/LAP87/OpenDJI/blob/6016ce701bf4f62ebef1c84f0d319228b0af5495/findings/dsp/n3-live-verification.md) in size (244,800 bytes), SHA-256 and 32-bit sum. All measurements below are static except the isolated shift simulation. No firmware code ran.

## What is worth investigating

1. **Phase calculation.** The 1,025 signed little-endian halfwords starting at data address `0x1AE58` equal `round(16384*cos(i*pi/2048))`. Another 1,025 at `0x1B65C` equal `round(16384*asin(i/1024))`, for i from 0 through 1024. Both decoders agree on four cosine base loads and one arcsine base load. The community assembler reproduces all five exactly. The latter initializes g5 at program address `0x21766` just before a hardware loop at `0x2176E` ending at `0x21902`. Follow how the loop indexes the table and handles signs. These are trigonometric tables. Their presence alone cannot establish atan2, CORDIC hardware or a faster FM discriminator.
2. **Repeated arithmetic candidates.** Of 133 main-code packets containing a two-cell slot starting with normalized `96A0` through `96A7`, 120 also contain a two-cell `BFF2 Dxxx` slot. All 133 have low nibble C or E in the second cell. This resembles an output-register selection, but the operand roles are unproven. All are concentrated in the same 12 KiB range, so repetitions may share one routine. Another six packets pair `AF85` with `BFD0 121C`. Compare their neighboring vector loads and known multiplies before assigning any arithmetic operation. No two-cell slot has been promoted to a confirmed instruction.
3. **Multiplication and scaling.** The stock code writes `vps0` settings 17 through 30 outside the current simulator table. Most occur in a sequence of branches with a common destination. Three of the four writes of mode 6 are followed within nine packets by a decoded `VA.vsqax`. Mode 29 also occurs four packets before that operation. The earlier zero observations used complex multiplication with different inputs. They cannot establish universal behavior across operations. Four known simulator gaps appear in this file, including `VA.vsqax` (15), `VA.vsqacx` (4), `VB.vaddint` (6) and `VB.vclr` (14).
4. **Unnamed vector fields.** Among 204 mode writes, 126 use 17 unnamed field IDs. Field 0x86 has 52 writes of zero. Field 0x88 has 36 writes of two and eight writes of zero. This confirms the G3 patterns recur here. The values' effects remain open.

## What the comparison counts

The [G3 boundary-v2 list](https://github.com/LAP87/OpenDJI/blob/0ecda0cc8eb4c9e89f31f9c261d68db3a04f08ec/findings/dsp/data/g3-dsp-boundary-v2-unknown-runs.csv) has 150 runs split into 221 proposed entries. 149 runs occur somewhere in N3 execution-order code cells. Of those, 118 have at least one match beginning at a packet boundary, and 107 have a match bounded on both sides. Only rank 121 was absent as a raw sequence. A run can span several packets or contain only operands. The G3 counts cover multiple variants and are not N3 execution frequencies.

G3 ranks 79 and 112 are exact standalone N3 shifts (five and four sites). [shift_check.py](../../research/shift_check.py) independently generates both forms using the existing assembler. Each passed 65,536 signed halfwords at 31 shift amounts from -15 to +15 against integer floor division or wrapping multiplication. Both control registers are deliberately set to different amounts. The 4,063,232 results count individual lane comparisons, not timings or hardware observations.

## Scanner validation

* The file has 43 code records, 20 data records and one terminator. The 42 consecutive main-code chunks occupy 168,160 bytes at zero. A separate 1,312-byte span begins at `0x73340000`. The main hash published in the [older table](https://github.com/LAP87/OpenDJI/blob/e1f282ff688bac3184a1ee97d50646253bd33c45/findings/dsp/data/n3-dsp-record-analysis.csv) matches only the first 4,096-byte record. The joined hashes are in stock.json.
* Joining records only when type, file order and destination continuity agree shows 26 packets spanning chunk boundaries. The original 27 framing warnings disappear. 29,034 parsed packets contain 26,462 unresolved normalized slot occurrences, with 13,365 distinct unresolved encodings. These are parser results, not counts of missing opcodes. OpenDJI's cell counts use different units.
* The unpacker omitted a prefix in 113 packets. Another 11 multi-tail packets contain an adjacent exact encoding of the known three-cell vector add/subtract operation. Their extension ownership is uncertain. The scanner records these as annotations and retains the original slots. Check packet_review.csv before trusting inferred operations. All PC values refer to packet starts.

## Reproduce offline

See [reproduction instructions](../../research/README.md).
