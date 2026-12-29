# Arithmetic conformance vectors

[vectors.py](../ceva_toolkit/vectors.py) defines 60 deterministic test programs. Their 80 result vectors contain 1,280 independently calculated 32-bit words. The programs consume initialized vector registers, issue arithmetic or mode operations, drain the pipeline and halt. They require no program-specific load/store instructions, external data addresses, branches, transport, SDK or firmware.

| Kind | Cases | Question |
|---|---:|---|
| Arithmetic | 20 | Do packed, whole-word, shift and paired-result operations agree in both vector units? |
| Mode | 30 | Do 14 named multiplier modes and two transitions match the proposed scale, sign and conjugation rules? |
| Schedule | 10 | Do dependent arithmetic paths and two simultaneous VA/VB packets retain the expected results at the selected distances? |

## Check one case locally

From the checkout, run `python -B -m unittest discover -s tests -p test_vectors.py -v` for all vector tests. This Python example inspects a single pair of dependent operations under strict timing checks.

```python
from ceva_toolkit import program
from ceva_toolkit.vectors import cases

case = next(c for c in cases() if c["id"] == "va-vb-d5")
words = program.assemble(case["source"])
result = program.run(words, case["fixture"], limit=64, collect=True)
print(case["metadata"], result["checked"], result["packets"])
for issue, packet in enumerate(result["trace"]):
    if packet["slots"] != ["nop"]:
        print(issue, packet["pc"], packet["slots"])
```

Here the VA producer issues at index 16 and the VB consumer at 21. The byte PC is a separate address. Every case in the current release occupies 48–128 PMEM bytes including padding. The longest simulated execution takes 47 packets through halt. The expected totals apply to the kernels themselves. Harness overhead is separate.

## Fixture contract

`cases()` returns fresh JSON-compatible dictionaries. Each has an `id`, qualified primary `instruction`, `kind`, assembly `source`, `fixture` and `metadata`. Use the full program, fixture and revision when comparing evidence across releases. The identifier alone cannot show whether operands or packet spacing changed.

1. The entry state requires both vector units enabled. The fixture defines 16 words per register. Read the real component from the low signed halfword and the imaginary component from the high signed halfword. Registers `v0` and `v1` hold the paired operands. Lanes 0–7 and 8–15 carry different samples.
2. Initialize **every** register in `fixture.registers`. Outputs use `v2` through at most `v5`. Each output word starts with the value `0xD00D0000 | (register_number << 8) | lane`. Generation rejects collisions with the corresponding expected word. A remaining sentinel indicates a possible missed write. Another run can reuse a sentinel, so separate freshness checks are necessary.
3. Each program explicitly selects `vsatmod=15`, `vrndx=0`, `vrndv=0`, `vmsn0=3`. Multiplication also selects `vps0`. Shifts set `vc0` via `VB.vmovi`. Treat these settings and result registers as clobbered between cases. The current model stores several mode fields without fully simulating all of their effects.
4. Capture all registers in `fixture.expect`, including intermediate results in dependent and transition cases. Preserve actual values for every lane even on disagreement. Compare only after independently establishing a valid completion. The scalar oracles use ordinary integer arithmetic and never read simulator outputs.

### What the vectors discriminate

**Addition and subtraction.** For lane 0, the two 32-bit inputs are both `0x80008000`. Independent wrapping halfword sums produce zero. A wrapping whole-word addition carries once into the high half and gives `0x00010000`. `vaddsub16` checks both sum and difference. `vswasw` checks the pair `A − jB` and `A + jB`. The other binary cases exercise bitwise AND and XOR.

**Shifts.** Both `VB.vshiftw` (16 bits) and `VB.vshift` (32 bits) cover logical and arithmetic right shifts of one and width minus one, zero shift and left shift by three. Negative odd values distinguish floor division from truncation toward zero. Cross-halfword carries distinguish the two element widths.

**Complex products.** The scalar oracle calculates the full signed product before dividing each component by a power of two, rounding down and retaining 16 low bits. The set exercises conjugating and ordinary multiplication, including the signed extreme where the full unscaled real component reaches 2³¹.

| `vps0` | Modeled right shifts in the same order |
|---|---|
| 0, 1, 2, 3, 4, 5 | 16, 15, 15, 14, 13, 12 |
| 8, 9, 10, 11, 12, 13, 14, 15 | 11, 10, 9, 8, 7, 6, 5, 4 |

These constants follow the numeric entries in the [pinned OpenOFDM scale table](../vendor/openofdm/dsp/ceva_asm.py). Selectors 6, 7 and 16 have no numeric mapping in the strict model. The suite excludes those selectors. For each conjugation choice, 1 and 2 predict identical outputs here. The other predicted signatures distinguish all remaining scales. The transitions `1 → 0 → 1` and `1 → 5 → 2` retain a result in a separate register for each step. Wait packets isolate the arithmetic from immediate mode-change timing.

### Scheduling controls

Packet distance 1 means that a consumer issues immediately after its producer. [Tests](../tests/test_vectors.py) check actual issued packet spacing after fetch-line padding, using [strict model distances](../vendor/openofdm/dsp/ceva_sim.py).

| Case prefix | Path | Modeled minimum | Control |
|---|---|---:|---:|
| `va-vb` | VA.vmpyxp → VB.vxor | 5 | 6 |
| `vb-va` | VB.vadd16 → VA.vmpyxp | 3 | 4 |
| `xor-add` | VB.vxor → VB.vadd16 | 2 | 3 |
| `addsub-butterfly` | VB.vaddsub16 → VB.vswasw | 4 | 5 |

Each pair uses the same operands and expected outputs. The control adds one issue packet of separation. `pair-add` combines a conjugate product with an independent packed addition, while `pair-shift` combines it with an independent arithmetic halfword shift. Both sibling outputs are checked.

A pass at a particular distance establishes agreement for that fixture and observed environment. It cannot identify the shortest possible hardware latency, guarantee sustained throughput, cover all register combinations, or establish an end-to-end receiver deadline. A simulation pass supplies model evidence only.
