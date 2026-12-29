# Published vector evidence

[E420Z's vector notes](https://github.com/E420Z/Dji-N3-G3-ceva-x-dsp-sdk-asm-dsm/blob/71dff17e6c311241040215ccd0bdf63d49acd55c/docs/VECTOR.md) describe hardware checks and distinguish them from inferred behavior. The [importer](../ceva_toolkit/published.py) reads the input and expected words from the corresponding [18 public example programs](../vendor/examples/vector). It checks a digest of the normalized sources against revision `71dff17` and reconstructs the two timing layouts locally. No example is executed.

These are historical reports from the authors. They do not establish a new hardware session, the identity of the test unit, its firmware revision, or the results for another device. Keep the source link and example name with every observation. The expected values come directly from the examples, independently of the toolkit simulator.

| Evidence | Result blocks | Interpretation |
|---|---:|---|
| Vector examples | 26 | Loads, stores, per-unit moves, arithmetic, shifts, real multiplication and streaming loops |
| Complex multiplication | 18 | One result block per mode setting in each source, covering 17 distinct settings |
| Timing | 31 | Results associated with a producer and consumer, including deliberately early reads |
| Timing control | 1 | The value observed before the write in the second timing example |

Each of the 76 records contains 16 unsigned 32-bit words. Several records can come from the same run. A block represents the **final reported memory**. For example, in [vec_copy.s](../vendor/examples/vector/vec_copy.s) the final word contains a pointer written after the vector store. The memory inputs retain all declared blocks. Programs that set constants using instructions may also have an empty memory input.

## Inspect the data offline

```python
from ceva_toolkit.published import rows

for row in rows():
    context = row["inputs"]
    if context["kind"] == "mode" and context["vps0"] == 4:
        print(row["source"], context["reported_right_shift"], row["outputs"])
```

Mode 4 appears in two programs with identical inputs and output words. The two source references are retained. The [scale table](https://github.com/E420Z/Dji-N3-G3-ceva-x-dsp-sdk-asm-dsm/blob/71dff17e6c311241040215ccd0bdf63d49acd55c/docs/VECTOR.md#L81-L90) describes signed conjugate complex multiplication. The low half contains the real component. Modes 6, 7 and 16 give all-zero results on this particular input. Their `reported_right_shift` is null to distinguish the zero observation from a shift count of zero. Other inputs could discriminate additional models.

## Interpreting timing

Three fields answer different questions.

- `reported_minimum` comes from the [authors' timing table](https://github.com/E420Z/Dji-N3-G3-ceva-x-dsp-sdk-asm-dsm/blob/71dff17e6c311241040215ccd0bdf63d49acd55c/docs/VECTOR.md#L95-L105). It summarizes the claimed first distance at which the new value is available.
- `source_distance` counts the written instructions between the producer and consumer, with 1 for the next instruction. The two examples contain one operation per packet.
- `packed_distance` includes the NOPs introduced by the vendored assembler when a packet would cross a fetch line. This is a reconstruction of the current layout.

For 11 of the 31 timing pairs, the reconstructed layout adds one packet. In [T5 of vec_latency2.s](../vendor/examples/vector/vec_latency2.s#L189-L200), the source places three fills at distances 1, 2 and 3 from a move. Reassembly puts them at 2, 3 and 4. The reported first words are `0x0BAD0000`, `0x5678` and `0x5678`. Resolving which distance was actually executed requires the historical assembled layout or a new trace. The importer preserves both readings and leaves the simulator timing rules unchanged.

Run `python -B -m unittest discover -s tests -p test_published.py` to cross-check all 1,216 output words against the sources, the published product shifts against independent arithmetic, and the timing partitions against the reconstructed layout.
