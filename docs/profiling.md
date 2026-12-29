# Reading a packet profile

The profiler measures **issued packets** and the operations inside them. A packet can carry work for several execution units. Its index advances by one regardless of the instruction width or the number of parallel slots.

## Try an optimization

Run these commands from the repository root with Python 3.10 or later.

```sh
python -m ceva_toolkit profile examples/iq_serial.s --input examples/iq.json --html serial.html
python -m ceva_toolkit profile examples/iq.s --input examples/iq.json --html paired.html
python -m ceva_toolkit verify examples/iq_serial.s examples/iq.s --input examples/iq.json
```

Open `serial.html` locally. Choose **VA + VB leads**. Packet #1 multiplies complex vectors on VA. The next packet adds the same inputs on VB. Their outputs differ and neither reads the other's result. In [iq.s](../examples/iq.s) those operations share a packet. The example drops from four issued packets to three and retains all four slots. Inspect both results against the fixture. A single fixture covers only its test values.

Try [filter.s](../examples/filter.s) with `--input examples/filter.json`. The two loads issue simultaneously on LS0 and LS1. Select the subtraction to see both incoming register dependencies. The store needs its result after just one packet under the simulator's rules. **NOPs with slack** highlights two alignment pads. The assembler needs them to fit the next instruction into a fetch line. This example illustrates why an apparent gap in the register schedule may persist after assembly.

## Choose the right input

| Input | What gets counted |
|---|---|
| `profile kernel.s --input fixture.json` | A bounded simulator run, including repeated loop PCs, stopping on an execution error |
| `profile kernel.s --static` | The decoded linear listing, including branch alternatives and padding after a halt |
| `profile trace.json` | The packet order saved by `simulate --trace` or `benchmark --trace` |
| `benchmark --html wide.html` | The synthetic 20 MHz CEVA24 job, after checking both widths |

Append `--html report.html` or `--json report.json` to a profile command for a full report. The HTML embeds all supplied packet text and works offline. Treat it as sensitive if the input is sensitive. The profile JSON contains analysis results. Use the original trace JSON as a replay input.

Use a linear listing to inspect an early read if strict simulation stops there. A static edge across a branch may connect instructions that never issue consecutively. An executed trace only covers the path and inputs actually exercised.

## Find the limiting work

Select a unit to filter the timeline. Its percentage is the share of packets with at least one slot on that unit. The percentages can total more than 100%. A blank cell only indicates that the unit has no listed slot there. A pipeline can still be busy with an earlier instruction.

The inspector shows a local dependency graph. Select any incoming or outgoing link to follow it to another packet. Its two numbers are the observed and required issue gaps. The next packet has gap 1. **Last observed reads** tracks a value up to the last reader in this trace. Values live at entry or exit can have missing endpoints.

| Link | Constraint |
|---|---|
| RAW, read after write | The reader depends on the writer. The required distance comes from the pinned simulator's strict `required_distance` function. |
| WAR, write after read | Preserve a reader before a later overwrite, with at least one issue step. |
| WAW, write after write | Preserve the order of writes across packets. Overlapping sibling writes raise a warning. |

All slots in one packet read a snapshot before sibling writes take effect. The analyzer tracks four-word vector portions for split VU loads, vector moves and transpose writes. Transpose reads conservatively cover entire sources. The inspector uses the architectural names `vi0` through `vi11` and `vo0` through `vo3`, corresponding to simulator indices 0 through 15.

The **unit floor** assumes one slot per named VA, VB, LS0, LS1, SC, S, M0, M1 or SQ unit per packet. It takes the largest of those slot counts. CMP, NOP and unidentified units are omitted from this calculation.

The **dependency floor** fixes existing packet membership and register order. Set each packet's earliest issue index to the maximum of its predecessors' earliest indices plus their respective required gaps, or zero for a source. The floor is one plus the largest resulting index among non-NOP packets. **Critical chain** follows one path that attains this value. The calculation ignores resource conflicts between independent nodes. Renaming registers, splitting bundles or changing arithmetic can change the floor.

For the synthetic wide CEVA24 baseline, 15,711 of 20,491 issued packets use VB. The dependency floor is 16,169 in this model. This suggests examining both VB-heavy operations and long register chains. Neither estimate predicts wall-clock time.

## Interpret review candidates conservatively

Each candidate is evaluated by shortening the supplied order at one boundary. The analyzer rejects cuts crossed by a register edge with no spare issue step. It excludes nearby unknown and sequencer operations within four packets, except a final halt. The VA + VB filter considers adjacent single-operation arithmetic packets and selects the first one. Candidates can compete for the same slack. Do not sum them as savings.

The model checks selected bundle restrictions involving VB with LS1 double loads or a dual-output VB with M0 and M1. It flags concurrent reads and writes of selected mode fields, where sibling order can change the simulator result. It tracks post-increment pointers, strides and explicit register accesses. Unsupported packets reset dependency tracking, including predicated stores with conditional pointer updates. This avoids inventing effects and can hide a dependency across the gap. The analyzer does not resolve memory aliases, branch effects, hardware loop placement, every lane or mode effect, program layout or every legal bundle. A trace with zero warnings still needs assembly, simulation and reference checks.

## Use the Python API

```python
from pathlib import Path
from ceva_toolkit.profiler import analyze, render

trace = [
    {"pc": 0, "slots": ["VA.vmpyxp{8op,conj} vi0[0], vi1[0], vi2[0]"]},
    {"pc": 6, "slots": ["VB.vadd16{8op} vi2[0], vi3[0], vi4[0]"]},
]
report = analyze(trace)
assert report["edges"][0]["required"] == 5
assert report["hazards"][0]["packet"] == 1
Path("early-read.html").write_text(render(report), encoding="utf-8")
```

Each entry contains a byte PC and a nonempty list of decoded slot strings in the OpenOFDM `decode_one` dialect. Packet indices start at zero. PCs may repeat. Schema 1 includes `summary`, `units`, `instructions`, `packets`, `edges`, `critical_path`, `hazards` and `opportunities`. Use [the profiler tests](../tests/test_profiler.py) to check new access rules against real encoder output and the simulator.
