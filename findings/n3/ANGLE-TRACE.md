# N3 phase research from the stock trigonometric tables

**The vector CORDIC serves as the comparison point.** The strongest stock lead is a scalar loop with conditional indexed accesses. Its structure is useful for investigating table-based alternatives. No evidence here establishes a single-instruction angle operation or a fast 32-lane lookup.

## What the file proves

The [offline check](../../research/angle_trace.py) reads the verified 01.00.0900 plaintext with the [joined record reader](../../research/scan.py). Data and program addresses belong to different spaces. Each row below matches **all 1,025** little-endian signed halfwords from index 0 through 1024, with less than half an LSB of error against the unrounded function.

| Data address | Value rounded to nearest integer | Confirmed program references |
|---|---|---|
| 0x1AE58 | 16384 × cos(πi/2048) | g5 at 0x22172, 0x2217C and 0x2221A, plus s2 at 0x22896 |
| 0x1B65C | 16384 × asin(i/1024), radians | g5 at 0x21766 |
| 0x1BE60 | 4096 × sin(πi/512)/(πi/512), with entry zero equal to 4096 | g5 at 0x2288E |

Both decoders identify these six immediate loads and the community encoder reproduces their original cells. Program addresses are packet starts. Counting only complete decoded loads excludes uncertain prefix associations. The new sinc reference immediately precedes the cosine load and a separate 270-packet loop ending at 0x232B2. This pairing is compatible with filtering or interpolation. It does not identify that routine's mathematical purpose.

## Partial reconstruction around 0x2176E

The script checks 22 instruction anchors independently of the six table references. It verifies the [community encoding](https://github.com/E420Z/Dji-N3-G3-ceva-x-dsp-sdk-asm-dsm/blob/71dff17e6c311241040215ccd0bdf63d49acd55c/docs/ISA.md) of each against its normalized slot. It does not run the code. Unidentified slots, calls and unresolved prefix ownership limit data flow conclusions.

1. The routine copies r0 and r1 into g2 and g3. Later, moves from g2 and g3 set up r7 and r6. The arcsine table address goes to g5. The next packet starts a hardware loop with an inclusive last packet at 0x21902.
2. At 0x21772 and 0x2177E the loop reads two doublewords via r7 and r6 into a4 and a2. A branch at 0x2178C selects between paths. The calculation of predicate pr2 remains unresolved. The taken path reaches stores of those same registers through r4 and r5. This looks like a pass-through case. The intervening unknown operations could still modify the values.
3. The other path calls 0x238EE, 0x10050, 0x102CE and 0x238EE in order. The left shifts by 10 and 22 are compatible with fixed-point processing. They do not prove that the code computes a ten-bit normalized arcsine index. Two candidate address calculations use g5 in the proposed base field, as detailed below.
4. The call at 0x218B2 has four delay packets. Two candidate table reads and a store of a6 through r4 are in that window. Later, a branch at 0x218E0 has one delay packet, which stores a5 through r5. The community decoder resolves the primary decoder's generic branch condition there as an unconditional delayed branch. It skips the two alternate stores and rejoins at 0x218F2.

The best-supported pseudocode names unknown transformations explicitly.

~~~text
repeat for the configured count:
    a4, a2 <- word_at(r7), word_at(r6)
    perform unresolved operations up to the pr2 branch
    if pr2:
        store a4 via r4 and a2 via r5
    else:
        call helpers and prepare two possible indices
        candidate reads based on g5, possibly selected by conditions
        store a6 via r4, then a5 via r5 at the later branch
    shared loop tail
~~~

The data could represent a pair of coordinates, two scalar channels or another paired quantity. Nothing observed establishes a normalization by magnitude, sign folding to the first quadrant, reconstruction of all four quadrants, or a weighted combination of consecutive table entries. A pair of independently selected accesses also fits the evidence. In particular, the two proposed reads have different selector fields. Treating them as adjacent interpolation points would require more evidence.

## A testable address-field hypothesis

In 160 normalized B3C9 slots in the main program, the proposed low five bits of the second cell select an index, bits 9 through 5 a base, and the upper field a destination. This is a hypothesis about register relationships. The arithmetic operator, scaling, effects of the upper bit and memory width remain open.

The test compares destination-like bits against pointer-like bits (5 through 3) in nearby short 44xx or long load-shaped entries. It counts **pairs** for which both shapes occur at the indicated spacing. The moves column compares the low field with a preceding SC.mov destination instead. These are local controls on one program, with shared code and possible selection bias.

| Packet separation | Earlier move matches index | Later short pointer matches | Later long pointer matches |
|---|---:|---:|---:|
| 1 | 2/31 | 0/7 | 2/10 |
| 2 | 85/94 | 58/59 | 44/44 |
| 3 | 12/42 | 3/12 | 0/4 |

At distance two, zero of the 94 move destinations match the proposed base or destination field. The pointer mismatch at 0xB6AE is preserved. That block interleaves several independent pointer setups. A matching pointer appears six packets later, which does not count toward the two-packet result.

Extending the field model to related selector values gives these two candidate chains. The same selector and pointer must match at both ends. This additional rule is provisional.

| Setup PC | Selector | Index | Base | Destination | Candidate consumer PC | Packet gap |
|---|---:|---|---|---|---:|---:|
| 0x218A2 | 6 | r1 | g5 | r3 | 0x218BE | 4 |
| 0x218AA | 5 | r2 | g5 | r0 | 0x218BA | 2 |

All eight g5-based candidates in the nearby cosine block at 0x22172 through 0x2228E have a matching short pointer in two to six packets. In the separate cosine/sinc loop, all 12 g5-based candidates match, while only one of eight s2-based candidates does. This weakens any claim of a general solution. The g5 value could also change inside calls or unidentified operations.

## Cost and decision

The arcsine loop contains 61 static packets, 103 decoded or unresolved slots and 78 unresolved slots. No VA or VB arithmetic was recognized there. Assuming only the recognized transfers, ordinary call returns and the documented delay counts, taking the first branch reaches **15** packets in the body. The calculation path reaches **59** plus four helper executions. These counts exclude setup, loop overhead, stalls and the helper bodies. Unrecognized control transfers could change both paths.

The [CEVA22 baseline](../fm/README.md) spends 7,116 simulated phase packets on 1,920 samples, about 3.71 per sample. A hypothetical one-sample scalar implementation of the 59-packet path would spend 113,280 packets before helper costs. The stock routine's actual sample count is unknown. A viable lookup experiment needs a cheaper index calculation and a way to serve many independent lanes. Any alternative needs separate measurement of phase and FM error at axes, low amplitudes, quadrant boundaries and wraparound.

## Reproduce

See [reproduction instructions](../../research/README.md).
