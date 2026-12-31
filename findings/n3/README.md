# N3 instruction atlas

[The 4,314-encoding snapshot](SNAPSHOT-4314.md) adds 1,158 measured forms and reports the control-flow, frame and vector studies separately. [Current hardware coverage](coverage-4314.csv) records the strongest evidence for each observed key.

The [receiver study](RECEIVER.md) reports 3,156 measured encodings across the full inventory. It includes 590 offline replay cases and distinguishes isolated observations from packet-only measurements.

The [N3 hardware screen](HARDWARE-SCREEN.md) reports 800 exact standalone samples from this atlas. The [validation procedure](VALIDATION.md) tracks the full firmware inventory, packet contexts, unresolved effects and hardware evidence. The static counts below remain the original baseline. Run `python -B scripts/check_n3_screen.py` from the repository root to check the filtered examples.

Open [the public atlas](../../docs/atlas.html) from a local checkout. This single file works offline. It includes searchable patterns, packet addresses, confidence, hypotheses, rationale, cross-profile hints and filtered CSV export. Research input is N3 01.00.0900. [Summary](summary.json) identifies the exact input by SHA-256.

| Group | Distinct forms | Static occurrences |
|---|---:|---:|
| Unknown slots | 13,365 | 26,462 |
| Provisional loop operation | 1 | 180 |
| Unnamed vector fields | 20 | 126 |
| Omitted prefixes outside the slot count | 58 | 113 |
| Total in atlas | 13,444 | 26,881 |

The scanner examined 29,034 packets and 44,986 normalized slots. A form can contain operand bits, or be one fragment of a larger instruction. Counts are static. Unknown slots have **1,474 high**, **3,183 medium**, **8,705 low** and **3 insufficient** confidence assessments. High confidence can refer to a structural role or a field even when the arithmetic operator is open. G3 and X1622 matches are comparative clues only.

### Where to start

- [Survey](N3-SURVEY.md) describes coverage, public controls and the limits of comparing images.
- [Arithmetic families](FAMILIES.md) compares possible extension orders. The paired-output filter includes 133 original sites and two `97D4 300C` candidates. Output roles have yet to be confirmed.
- [Angle trace](ANGLE-TRACE.md) covers the arcsine loop, trigonometric tables and the pointer-field hypothesis. Its current scalar paths give no demonstrated speedup over the vector CORDIC.
- For the `6xxx` family at 56 sites, a decoded conditional branch follows three packets later at 43. Bit 11 predicts the branch predicate in all 43 cases. Both nearby controls miss, one at distance two and one at four. This suggests a predicate selector. Inputs and the condition are unknown.

### Use the data

Join [encodings.csv](encodings.csv) and [occurrences.csv](occurrences.csv) by **scope and encoding**. Keep cells and addresses as text. The six occurrence fields retain normalized forms, byte PCs, code sections, slots and proposed reconstructions. The report includes no raw packet columns, adjacent disassembly windows, executable image or data section. [Operand agreement](operand_sweep.csv), [numerical contracts](contracts.csv) and [model gaps](support.csv) provide synthetic comparison data.

Run `python scripts/public_atlas.py --check` in the repository root. It validates the published CSVs and rebuilds the HTML in memory. The [workbench](../../research/README.md) explains how to regenerate supporting evidence for an external program locally. `python scripts/public_atlas.py --source PATH_TO_LOCAL_ATLAS` refreshes this study from a local result. Inspect the exported fields before committing any revised findings.
