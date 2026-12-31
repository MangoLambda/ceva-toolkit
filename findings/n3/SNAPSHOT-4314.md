# N3 hardware evidence and packet reconstruction

**4,314 of 18,538 normalized encodings have hardware evidence.** The remaining 14,224 have no accepted measurement in this snapshot. The [coverage table](coverage-4314.csv) uses one row per encoding. Different register selections can produce distinct encodings of the same operation.

| Strongest observation | Earlier snapshot | Added | Total |
|---|---:|---:|---:|
| Standalone | 2,992 | 278 | 3,270 |
| Member isolated from a firmware packet | 0 | 880 | 880 |
| Packet only | 164 | 0 | 164 |
| Total | 3,156 | 1,158 | 4,314 |

The new evidence comes from 96 recovered N3 sessions with 5,760 accepted jobs and 368,640 matching output words. Jobs include matched controls and repeats. Partial sessions contribute no passes. A standalone or isolated measurement applies to the outputs and inputs tested. A packet result leaves the effects of its individual members open. The [earlier table](hardware-coverage.csv) retains overlapping packet evidence and reboot history.

The [firmware identity](summary.json) is N3 01.00.0900. The inventory spans 44,986 normalized slots in 29,034 packets. The [procedure](VALIDATION.md) describes the evidence criteria. [Snapshot counts](snapshot-4314.json) preserve the separation between measurements and static models.

## Replay the measurements

Run from the repository root with Python 3.10 or later. The checks use only the standard library.

```sh
python -B scripts/check_n3_4314.py
python -B -m unittest research.test_n3_4314 research.test_n3_receiver
```

The checker recomputes arithmetic and branch outcomes from filtered samples and checks structural relationships in the exported tables. Session recovery and the full firmware analysis require the private source material. The public files omit device identifiers, raw packet windows, executable images and private session logs.

### Signed products

The [285 samples](product-samples.csv) cover 120 individually measured forms of 89CC, 8BCC, 89D8 and 8BD8. Three more have only packet evidence. Each row records two input words, the initial destination for multiply-accumulate, and the observed low 32 bits. A blank initial value denotes a plain product.

For the second cell, bits 14 and 15 select the low half of the first and second inputs respectively when set. The other choice is the high half. Bits 13 and 12 select unsigned treatment for the first and second operands. The checker tries all four sign combinations for each observation and intersects the surviving choices per encoding.

| Unique fit | Encodings |
|---|---:|
| Both unsigned | 98 |
| Both signed | 11 |
| Signed then unsigned | 5 |
| Unsigned then signed | 5 |

For `89D8 E200`, both inputs use the same half of the same register. Exchanging the signed and unsigned roles leaves the result unchanged. Upper accumulator bits, flags and saturation remain outside these measurements.

### Immediate comparison

The [predicate samples](predicate-samples.csv) contain 36 issues and 36 matched omissions for six inequality forms. Omissions preserve the seeded path. A signed seven-bit immediate matches all 36 issues. Every other signed or unsigned width from four through seven bits misses at least ten. For `89D4 92E1`, input −18 took the inequality path. The signed six-bit interpretation predicts equality. The seven-bit field represents +46.

## What the packet context suggests

The following results are offline reconstructions. They contribute zero hardware passes.

**Control flow.** All 3,647 candidate direct targets land on packet boundaries. A delay model of 0, 1, 2 or 4 following packets predicts the frame restoration and link-register pop at all 169 continuations of calls to 0xad0a. Adding `9D40 10FF` as a possible delayed return raises the number of direct call sites with a finite structural path back from 1,261 to 1,998 of 2,002. This search forbids implicit fall-through into another call entry. Three further sites require crossing an alternate entry. The remaining startup path branches back to initialization. Many paths share the same helper, so their agreement cannot prove the return mechanism.

**Frame accesses.** A frame depth of eight bytes per unit fits 2,398 proposed accesses, with 38 frames reaching the lower bound. A seven-byte scale excludes 489 sites. Larger units leave unused space. Of 1,653 transfer keys, 266 have multiple candidate offsets across physical sites. The model sign-extends bare six-bit offsets or appends a signed upper field above the low six bits. The compression evidence alone cannot distinguish the short ranges −32 through +31 and −33 through +30.

**Wide slots.** [154 normalized accesses](wide-accesses.csv) across 112 keys form 61 groups. Group by `group_pc` and `selector` together. There are 29 head/companion groups and 32 head/two-phase groups. Among 23 proposed frame slots in ten frames, 22 occur in both layouts. The companion falls at +64. The two computed pointers fall at +64 and +72 if g0 identifies the frame base. Incorporating packet extensions changes six apparent −248 differences to +8. Following the branch at 0x166fa also changes the selected source of four pointers. An 80-byte footprint fits every proposed slot. At 84 bytes, 12 overlap a following slot and nine intersect scalar accesses. Shorter footprints can fit too. The direction, effective transfer size and register contents are open.

**Vector operands.** [851 site projections](vector-operands.csv) include 656 candidate loads and 195 candidate stores. All 477 immediate load projections round-trip through the encoder. The pointer step in bytes is 16 times the signed 12-bit field formed from the upper ten bits and header bits 2–1. For register-based modes, the table names the stride source or marks it unknown. The reference column is a comparison form. It gives no additional credit to the packet.

[44 field conflicts](field-conflicts.csv) affect 39 normalized keys. In 38 cases the trailing field may belong to the final full body. Six involve a long prefix. At 0x1185c the displayed `E751 4028 380E` suggests +896 bytes. The packed upper field gives +64, consistent with a standalone measurement of `E751 4028 3801`. The actual packet still needs a discriminating observation. The checker compares the exported assignments and tests that substituting +896 fails the proposed model.
