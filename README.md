# XC DSP Toolbox

[![Offline conformance](https://github.com/MangoLambda/xc-dsp-toolbox/actions/workflows/check.yml/badge.svg)](https://github.com/MangoLambda/xc-dsp-toolbox/actions/workflows/check.yml)
[![License](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue)](LICENSE)

XC DSP Toolbox is an independent community project. Use it to write, assemble, test and profile DSP kernels for the **Sparrow2 CEVA-XC** processor using Python 3.10 or later. The checkout includes the source of the assembler, disassembler, simulator and synthetic FM benchmark. Run the included jobs offline with no device, vendor SDK, firmware or Python runtime dependencies beyond the standard library.

**[Instruction reference](docs/isa.md)** · **[Optimization walkthrough](docs/profiling.md)** · **[N3 instruction atlas](findings/n3/README.md)** · **[FM results](findings/fm/README.md)** · **[Contribute](CONTRIBUTING.md)**

## N3 receiver research

[The latest N3 findings](findings/n3/SNAPSHOT-4314.md) cover **4,314 encodings with hardware evidence**. Replay 285 product observations and 72 predicate trials, then check the proposed frame slots and vector pointer steps with `python -B scripts/check_n3_4314.py`.

[Replay 590 filtered hardware trials](findings/n3/RECEIVER.md) for IQ power, conjugate products, vector sums, memory transfers and conditional execution. The [coverage table](findings/n3/hardware-coverage.csv) separates standalone and joint packet measurements for 3,156 encodings. Run `python -B scripts/check_n3_receiver.py` offline.

## Try a parallel packet

```sh
git clone https://github.com/MangoLambda/xc-dsp-toolbox.git
cd xc-dsp-toolbox
python -m ceva_toolkit verify examples/iq_serial.s examples/iq.s --input examples/iq.json
python -m ceva_toolkit profile examples/iq.s --input examples/iq.json --html iq.html
```

The first command checks two implementations against the same signed IQ test vectors. [Serial](examples/iq_serial.s) takes four packets. [Paired](examples/iq.s) takes three. Both produce the expected 16 complex products in v2 and 32 halfword sums in v3.

```text
enc_vlbf(1, "vps0")
enc_va_vmpyxp(0, 1, 2, conj=True) || VB.vadd16{8op} vi0[0], vi1[0], vi3[0]
halt
```

Open `iq.html` locally. Select the middle packet to inspect its VA multiply and VB addition. Try the [two-tap difference](examples/filter.s) next to see two parallel vector loads feeding an arithmetic operation.

## Compare predicted and observed arithmetic

Open the [evidence dashboard](docs/evidence.html) locally or [download the example database and dashboard](https://github.com/MangoLambda/xc-dsp-toolbox/releases/tag/v0.2.0). The example contains **60 simulations, 76 published result blocks and zero new hardware observations**.

```sh
python -m ceva_toolkit hardware plan
python -m ceva_toolkit hardware simulate --db local.sqlite --html bench.html
python -m ceva_toolkit hardware rehearse --db local.sqlite --html rehearsal.html
python -m ceva_toolkit hardware isa1 --out isa1-copies
```

These commands run offline. Rehearsal exercises the loopback monitor and records a mock session. The last command writes seven separate arithmetic modules to a new directory. It leaves existing FM and sync code alone. The [bench guide](docs/hardware.md) covers importing ISA1 reports, the RAM-only monitor and recovery checks. See the [arithmetic vectors](docs/vectors.md) for the predictions and [published evidence](docs/published.md) for prior results.

**Physical bench integration** requires a trusted fixture with the fixed tests already resident. The [Python monitor](ceva_toolkit/bench_server.py) and [portable C controller](bench/README.md) implement the session, execution, readback and cleanup protocol. The N3-specific hardware callbacks and independent watchdog are still required. The serial link is a toolkit interface for a lab fixture. No stock N3 serial support is assumed.

## Use the tools

```sh
python -m ceva_toolkit docs vmpyxp
python -m ceva_toolkit asm examples/filter.s -o filter.bin
python -m ceva_toolkit disasm filter.bin
python -m ceva_toolkit simulate filter.bin --input examples/filter.json
python -m ceva_toolkit profile filter.bin --static --html layout.html
python -m ceva_toolkit benchmark --html wide.html
```

For a shorter command, `python -m pip install .` installs the `ceva` CLI. The source checkout runs directly, including in an offline environment. Installation uses the Python build tooling specified in [pyproject.toml](pyproject.toml). Keep Python assertions enabled.

| Question | Start here |
|---|---|
| What can I assemble or simulate? | Open [docs/isa.html](docs/isa.html) locally. Search **67 mnemonic groups**, 129 synthetic examples, 83 bit layouts and 85 fixed encodings. Each sample has its own evidence. |
| How are registers, labels, packed bytes and fixtures represented? | [Program and fixture formats](docs/programs.md) |
| Which instruction is delaying the next operation? | [Profiler](docs/profiling.md) with register dependencies, per-unit timelines and scheduling suggestions |
| How do I reproduce the receiver benchmark? | [CEVA24](vendor/ceva24/README.md) checks all synthetic outputs against a scalar model. The 20 MHz job issues **20,491 packets** and occupies 6,144 program bytes. |
| What is still unknown? | Open [docs/atlas.html](docs/atlas.html) locally. Explore **13,365 unresolved encodings** at 26,462 sites with hypotheses, address search and confidence levels. |
| How can I study a program of my own? | [Research workbench](research/README.md) with public examples, a local SQLite index and evidence checks |

The HTML files are self-contained. Download them or open them in a clone. GitHub's source view displays markup.

## What the results mean

A known encoding, a working simulator path and a measured hardware result are separate claims. The toolkit preserves that distinction. Unknown instructions remain visible. The strict runner rejects several operations whose effects the upstream simulator omits. Timing rules can disagree across revisions and processors. **Packet counts do not establish elapsed microseconds.** The profiler proposes changes for review. It leaves program rewriting to the developer.

No device loader, original DJI firmware, decrypted image, program dump or recorded IQ is in this repository. The [findings](findings/n3/README.md) include instruction patterns, addresses, analytical data and original research. The two optional research tests that need an external image skip when their inputs are absent.

## Reproduce and contribute

```sh
python scripts/check_sources.py
python scripts/bench_tables.py --check
python scripts/public_atlas.py --check
python -m unittest discover -s tests
python -m unittest discover -s research
python -m ceva_toolkit benchmark
```

[Public forks and provenance](docs/sources.md) explain the 64 pinned files. [Contributing](CONTRIBUTING.md) covers adding an instruction, publishing evidence and testing a kernel.

Independent community project. CEVA and DJI product names identify the target. This project has no manufacturer endorsement. Distributed under [AGPL-3.0-or-later](LICENSE) with upstream licenses preserved in [vendor](vendor). See [NOTICE](NOTICE), [OpenOFDM credits](vendor/openofdm/NOTICE) and [Analog credits](vendor/ceva24/THIRD-PARTY.md).

toolya — https://toolya.dev
