# Instruction reference

Open [isa.html](isa.html) in a browser or search the checked-in [catalog](../ceva_toolkit/data/catalog.json) from the command line. The HTML contains its own data and works offline. GitHub displays the HTML source, so use a local checkout for the interactive view.

```sh
python -m ceva_toolkit docs vmpyxp
python -m ceva_toolkit docs "0xEE04 4080"
python -m ceva_toolkit docs VB.vxor --json
python -m ceva_toolkit docs --html my-reference.html
```

The CLI accepts a mnemonic, alias, encoder name, hex cells or words from an effect description. Exact mnemonic matches rank first. Search operates on known examples, fixed bits and descriptions. Use the disassembler to decode new inputs.

## Coverage

Each row groups a qualified mnemonic such as `VB.vshiftw`. The v0.1 catalog has 67 groups, 129 synthetic samples, 83 parameterized bit layouts and 85 fixed encodings. The same instruction can appear in several of those counts. The scope is the named operations in three specific public sources for the Sparrow2 family.

| Check | Coverage | Evidence |
| --- | ---: | --- |
| OpenOFDM assembly | 65 groups | 124 calls exercising all 76 individual instruction encoders |
| E420Z text assembly | 55 groups | 100 sample encodings survive text round trips |
| Model dispatch | 57 groups | Every sample in the group passes the isolated dispatch check |
| Partial dispatch | 3 groups | `S.cmp`, `SC.mov`, `SQ.callr` each include an unsupported sample |
| Recognized stubs | 2 groups | The interpreter skips `LS0.push` and `LS0.pop` |
| Unsupported by the model | 5 groups | `VA.vmpy`, `VA.vsqax`, `VA.vsqacx`, `VB.vaddint`, `VB.vclr` |
| Output timing rules | 45 groups | At least one tracked producer class in the sampled forms |

A backend label requires one matching sample. Expand the examples to see each form. The OpenOFDM listing and E420Z syntax can differ. For example, a two-cell load can reassemble to a one-cell load with the same displayed operands. The E420Z text is then marked decode-only for that sample. Use the listed encoder call to recover the exact cells. PC-relative samples use a byte PC of zero.

The simulator probe dispatches one isolated operation in a fresh interpreter with synthetic data. It checks consumed length for non-branches, checks a saved return for relative calls, and marks the two ignored stack forms as stubs. It does not execute a program, verify the mathematical result or check every operand. Validate actual calculations against independent test vectors. No sample here establishes hardware support, latency, packet legality or transferability between chip revisions.

## Using the data

```python
from ceva_toolkit.catalog import search

xor = search("VB.vxor")[0]
print(xor["examples"][0]["encoder"])  # enc_vb_alu('vxor', 0, 1, 2)
print(xor["distances"]["vb_vxor"]["vb"])  # 2 issue packets
for sample in xor["examples"]:
    print(sample["cells"], sample["model"], sample.get("writes", {}))
```

Schema version 1 has top-level `revisions` and `records`. A stable lower-case `id` identifies each group. Its `examples` hold cells in execution order, the declared encoder call, matching text when available, dispatch status and observed scoreboard events. A register in `reads` or `writes` maps to a consumer or producer class. A missing event can mean that the interpreter does not track that state.

Each `layouts` item holds E420Z's fixed values, masks, operand maps and constraints. For each 16-bit cell index i the required test is `word[i] & mask[i] == fixed[i]`. Hex cells are space-separated. In `fields`, each four-element array maps an operand bit to a zero-based cell and bit position, followed by an inversion flag. `same` gives operand equality constraints. `signed` lists sign-extended operands. `categories` maps named operand choices to their bit positions and values. A matching mask is only the first check. Operand constraints, shared extensions and packet structure still matter. OpenOFDM-only encodings link to source formulas in `encoders`.

The `distances` map uses [strict simulator rules](https://github.com/OpenOFDM/openofdm/blob/4790ad2bd8a533cefb4eb6c18c078f6cf300b849/dsp/ceva_sim.py). A distance of 1 allows the next issue packet. A distance of 2 requires one intervening packet. An empty map means this probe has no output rule to offer. The table covers selected readers. It omits memory aliases, control flow, some side effects and resource conflicts. Keep the assumptions visible when scheduling.

Two discrepancies matter for contributors. [OpenDJI's timing table](https://github.com/LAP87/OpenDJI/blob/6016ce701bf4f62ebef1c84f0d319228b0af5495/findings/dsp/data/ceva-x-latencies.csv) reports 3 packets between a vector load and a store and 1 from `SC.cmpzs` to a predicated store. The pinned model uses 1 and 2 respectively. The reference flags these differences. Independent validation would need the specific producer, consumer, target and settings.

## Sources and regeneration

| Public snapshot | Role |
| --- | --- |
| [OpenOFDM 4790ad2](https://github.com/OpenOFDM/openofdm/tree/4790ad2bd8a533cefb4eb6c18c078f6cf300b849/dsp) | Individual numeric encoders, disassembly, simulator dispatch and strict issue distances |
| [E420Z 71dff17](https://github.com/E420Z/Dji-N3-G3-ceva-x-dsp-sdk-asm-dsm/tree/71dff17e6c311241040215ccd0bdf63d49acd55c/cevax) | Parameterized layouts, fixed forms, text assembly and decoding. The [toolkit fork](https://github.com/MangoLambda/Dji-N3-G3-ceva-x-dsp-sdk-asm-dsm/commit/09e8e8d98ca45a1e27864cd9c73b335c0854ccdf) accepts whitespace around commas and preserves bit 31 of absolute branch targets. |
| [OpenDJI 6016ce7](https://github.com/LAP87/OpenDJI/tree/6016ce701bf4f62ebef1c84f0d319228b0af5495/findings/dsp/data) | Public instruction summary, fixed encodings, layout cross-checks and timing comparisons |

All 51 OpenDJI instruction summary rows are indexed. The builder checks 79 OpenDJI layout patterns and fixed bits against E420Z, then checks the 85 fixed encodings using E420Z's 79 fixed entries and six additional formula results. Four E420Z layouts cover control register transfers. The sources overlap. Agreement is useful for compatibility but cannot establish independent hardware evidence. The builder excludes four multi-instruction initializers and the VLIW packet header from instruction counts.

Tests and routine use need only this checkout. To regenerate the artifact, obtain the pinned public OpenDJI tables. The following commands use a separate, sparse checkout for them.

```sh
git clone --filter=blob:none --no-checkout https://github.com/LAP87/OpenDJI.git ../OpenDJI-tables
git -C ../OpenDJI-tables sparse-checkout set findings/dsp/data
git -C ../OpenDJI-tables checkout --detach 6016ce701bf4f62ebef1c84f0d319228b0af5495
python -B scripts/catalog_build.py --opendji ../OpenDJI-tables --check
python -B -m unittest discover -s tests -p test_catalog.py
```

To add a form, edit [catalog_specs.py](../scripts/catalog_specs.py), add source-backed coverage and tests for the affected backend, then run the builder without `--check`. Review the generated JSON and HTML together. Record effects the model actually implements, mark unsupported semantics, and document any timing conflicts. Adding a new source revision requires reviewing its attribution, pin and normalized file digests in [catalog_build.py](../scripts/catalog_build.py). Keep external firmware and captures out of fixtures.
