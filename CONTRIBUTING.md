# Contributing

Start with a clean checkout. The reference tests run offline on Python 3.10+ with assertions enabled. You can contribute documentation, a reproducible failure, a new kernel, a timing correction or a proposed interpretation without access to hardware.

## Add or revise an instruction

1. Identify the target, unit and mnemonic. Include a public source revision or a self-contained derivation, the operand domains and at least one synthetic example. Keep inferred register fields separate from a proposed operation.
2. Add an independent expected value. Include negative inputs, signed extremes, saturation, rounding and lane boundaries where relevant. Test a counterexample that rules out a competing interpretation.
3. Modify the applicable [public fork](docs/sources.md) first if the encoder, decoder or model needs changes. Include its tests. Update the snapshot in `vendor/` from a reviewed commit and record the upstream path, Git blob ID, SHA-256 and revisions in [sources.lock.json](sources.lock.json). Preserve notices. Check with `python scripts/check_sources.py --remote`.
4. Update [catalog_specs.py](scripts/catalog_specs.py), then [regenerate the reference](docs/isa.md). Include sample failures and model gaps. If a later source changes the latency, preserve the earlier observation with its scope.
5. Add tests in [tests](tests). Exercise both an independent oracle and the strict runner. Check the profiler's register reads, writes and timing when relevant. A successful assemble/decode round trip proves consistency between those paths only.

| Claim | Minimum evidence to include |
|---|---|
| Observed form | Scope, count, source identity and how slots were normalized |
| Proposed fields | Masks, predicted operands, alternatives, held-out examples and mismatches |
| Encodable | An accepted source spelling and exact expected cells from a second source |
| Modeled arithmetic | Independent scalar arithmetic, expected lanes and explicit modes |
| Hardware behavior | Reproducible measurements, target revision and conditions with sensitive identifiers removed |
| Timing | Producer, consumer, tested distances, pass/fail boundary and affected processor |

## Submit a kernel

Document input layout, signedness, range, gain, clobbers, alignment, padding, persistent state and output layout. Start from [the two IQ implementations](docs/profiling.md). Include a reference fixture, both old and new packet counts and program size. State whether any sample changes. A shorter schedule can change arithmetic or cost more memory.

## Test and review

```sh
python -m unittest discover -s tests -v
python -m unittest discover -s research -v
python scripts/check_sources.py
python scripts/public_atlas.py --check
python -m ceva_toolkit benchmark
```

Two optional research tests use externally supplied files. The main test suite, benchmark and public atlas need no external files. For a change to CEVA24, set `OPENOFDM` to the absolute path of `vendor/openofdm` and run `python -m unittest discover -s vendor/ceva24`.

Keep stock firmware, dumps, packet windows, proprietary SDK materials, device credentials, personal identifiers and private captures outside published commits. Include the original analysis, evidence, synthetic vectors and measurements you can share. Inspect the staged diff and history. The [public atlas builder](scripts/public_atlas.py) projects only selected analytical fields. Keep public changes compatible with the [license](LICENSE) and [attribution](docs/sources.md).
