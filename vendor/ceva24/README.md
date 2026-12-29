# CEVA24 synthetic FM benchmark

Reproduce a complete four-antenna receiver job in a CPU-only Python process.
The benchmark assembles the worker in memory, runs it under strict CevaSim
timing checks and compares the output with independent sequential arithmetic.
All IQ input is synthetic. The external buffers use artificial addresses in
the simulator's sparse memory. No device, firmware, capture files or SDK are
required.

## Run

Use Python 3.10 or later with assertions enabled. Set `OPENOFDM` to the
directory **containing** `dsp/`. Only three files are needed from the
[OpenOFDM revision](https://github.com/OpenOFDM/openofdm/tree/4790ad2bd8a533cefb4eb6c18c078f6cf300b849/dsp)
identified by [native.py](native.py). The benchmark checks the contents of
`ceva_asm.py`, `ceva_sim.py` and `dsp_container.py` after normalizing line
endings. There are no pip dependencies.

From this directory, with an OpenOFDM checkout or vendored source tree available,
set the path using `export OPENOFDM=/path/to/openofdm` in a POSIX shell or
`$env:OPENOFDM = 'C:\path\to\openofdm'` in PowerShell. Then run

```sh
python -B benchmark.py
python -B benchmark.py --json --trace trace.json
python -B -m unittest -v test_benchmark
```

| Width | Simulated packets | Issued slots | NOPs | Program bytes |
|---|---:|---:|---:|---:|
| 10 MHz | 18,186 | 24,151 | 1,458 | 5,696 |
| 20 MHz | 20,491 | 27,122 | 1,497 | 6,144 |

The wide build fills its 6,144-byte program budget. Issued packets do not
establish elapsed time, a hardware deadline or reception quality.

## What the benchmark checks

Each width starts from zero FIR history with the NTSC detector table.
The input repeats a deterministic 7,680-byte IQ window twice at 10 MHz and
four times at 20 MHz. Each run produces 1,920 samples. The wider path averages
pairs of signed IQ records before combining four antennas. Both paths use a
seven-tap FIR and eight CORDIC rotations.

The worker waits through four busy status polls per simulated raw transfer.
There is one transfer at 10 MHz and four at 20 MHz. The benchmark counts
packets between successive visits to the waiting loop for one job, excluding
initialization. It rejects reads ahead of the completed input span.

[reference.py](reference.py) checks all combined IQ bytes, FIR history, FM
differences, edge samples, anchor, feedback products and sync tags. A second
check compares the output hash, packet count and program size against the
original CEVA24 synthetic result. Keep the scalar checks when exploring
alternative schedules. A changed schedule can require a new cost baseline.

`--json` emits one object with a `results` list and per-region operation
counts. Each slot is attributed to a region by its packet's byte address.
Unit totals use the decoder's explicit prefixes. The `other` bucket contains
unqualified comparisons and returns. The optional `--trace` file contains
the 20 MHz job in issue order. Each element has a byte address `pc` and a
`slots` array of disassembled instructions. Loops produce repeated addresses.

## Credits

This benchmark adapts Tinkerglass Analog's CEVA24 worker and earlier synthetic
reference tests. It uses the OpenOFDM assembler and simulator by earlynerd and
contributors. See [THIRD-PARTY.md](THIRD-PARTY.md), [NOTICE](NOTICE) and
[AGPL-3.0-or-later](LICENSE). toolya — https://toolya.dev
