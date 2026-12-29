# CEVA instruction research

Run these scripts from `research/` in a source checkout with Python 3.10 or
later. They use the toolkit's vendored OpenOFDM modules, E420Z codec and
public examples. Leave Python assertions enabled. The default checks need
only the standard library and these local files.

The static scanner accepts externally supplied plaintext. It never executes
the image. Numerical checks run named operations assembled from source in
CevaSim. No device, radio connection or SDK is involved.

## Start with public examples

Use a new, **private folder outside the checkout** for each study. Replace
`WORK` below with that folder's path. Create it before using SQLite.

```sh
python -B -m unittest discover
python -B lab.py --db WORK/examples.sqlite build
python -B lab.py --db WORK/examples.sqlite examples
python -B lab.py --db WORK/examples.sqlite replay
python -B lab.py --db WORK/examples.sqlite find vmpy
python -B lab.py --db WORK/examples.sqlite export WORK/examples
```

| Check | Expected result |
|---|---|
| Two-assembler comparison | 28,352 agreements and 3,776 forms accepted by OpenOFDM alone |
| Integer arithmetic | 80 simulator cases and 5 scalar replacement contracts |
| Public E420Z source | 35 examples, 5,726 packets |
| CEVA24 synthetic profile | 18,186 narrow packets and 20,491 wide packets |

`build` computes fresh arithmetic, model and performance data. `examples`
assembles the public programs for static inspection. `replay` compares the
stored scalar contracts, operand counts, simulator coverage and arithmetic
cases against fresh results. Run it before rebuilding a prior study because
`build` replaces those baselines.

Read [sweep.py](sweep.py) for the register and modifier domains. [goals.py](goals.py)
tests proposed numerical replacements over finite domains. [infer.py](infer.py)
fits real and complex multiplication models to expected outputs in the E420Z
examples. [probes.py](probes.py) generates distinguishing inputs for ambiguous
cases. Each prints JSON when invoked directly, except the sweep and numerical
contracts which are exposed through `lab.py`.

The optional `capture LOG` command reads a previously collected, isolated
ISA1 arithmetic log and stores structured rows in the selected private
database. The tests generate those rows synthetically. Keep the database
private even after exporting a summary.

## Inspect a supplied program

```sh
python -B lab.py --db WORK/program.sqlite scan PROGRAM --format pmem --base 0x1000
python -B lab.py --db WORK/program.sqlite report
python -B lab.py --db WORK/program.sqlite export WORK/program
```

Use `pmem` for complete 16-byte fetch lines in memory order or `cells` for
little-endian 16-bit words in execution order. A `container` or `bllk` file
supplies its own load addresses. `bllk-joined` merges contiguous code records
in file and load order before identifying packets. Data records, gaps and
rewinds terminate a span. Wrapped inputs are rejected.

The export preserves provisional loop operations, unnamed vector fields and
unresolved slots as separate classes. [packet_forms.py](packet_forms.py)
records possible reconstructions alongside the original packet split.
`extensions.csv` and `contexts.csv` can contain actual code. Treat the
database, CSV files and generated HTML as private material.

## Reproduce the N3 study

Use a **separate empty database** and an existing plaintext record file
matching the N3 01.00.0900 digest in [stock_report.py](stock_report.py).
Replace `IMAGE` below with its path. The first command optionally downloads
only pinned public data from [OpenDJI](https://github.com/LAP87/OpenDJI)
and [seewa-eks](https://github.com/fxsheep/seewa-eks). No local data is sent.
Omit `--fetch` to use existing tables and verify their hashes offline.

```sh
python -B sources.py WORK/scan --group all --fetch
python -B lab.py --db WORK/n3.sqlite scan IMAGE --format bllk-joined
python -B lab.py --db WORK/n3.sqlite export WORK/scan
python -B atlas.py IMAGE WORK/scan WORK/atlas
```

Open `WORK/atlas/index.html` locally. The file includes per-site raw packets
and their lexical neighbors. This private report covers 29,034 packets and
44,986 slots. The 13,365 unresolved encodings include operands and potential
fragments. Confidence describes the proposed role or field. It cannot
establish exact arithmetic, execution timing or hardware support.

The other analyses can share the same input and external workspace.

```sh
python -B stock_report.py IMAGE WORK/scan/g3-v2.csv WORK/scan
python -B angle_trace.py IMAGE
python -B families.py IMAGE WORK/scan
python -B scalar_leads.py IMAGE
python -B public_matches.py WORK/scan/review.csv
python -B check_packed.py WORK/scan/extensions.csv
python -B g3_review.py WORK/scan WORK/g3
python -B shift_check.py
```

- The stock report compares packet boundaries and Q14 tables. The angle
  trace adds the sinc table, two possible loop paths and address-field
  checks. The family study compares alternative extension orders.
- The public crosswalk checks complete-slot matches against two OpenDJI
  tables and the vendored assemblers. The G3 study reviews 150 published
  patterns. Cross-processor matches are leads for further work.
- The packed arithmetic test independently assembles supported add/subtract
  and conjugate multiply operations. No scanned packet is executed.
- To include all seven OpenDJI ISA tables in a synthetic study, add
  `--tables WORK/scan` to `lab.py … build`. This adds 309 reference rows.

Two tests accept optional local inputs. `CEVA_N3_IMAGE` selects the exact N3
plaintext. `CEVA_OPENOFDM_FIXTURES` selects an unmodified OpenOFDM checkout
at revision `4790ad2` containing five original RPC containers. The tests
skip these inputs by default.

## Credits

The original Tinkerglass Analog research is licensed under
[AGPL-3.0-or-later](../LICENSE). See [NOTICE](../vendor/ceva24/NOTICE)
and the [benchmark attribution](../vendor/ceva24/THIRD-PARTY.md).
The toolkit vendors [OpenOFDM](https://github.com/OpenOFDM/openofdm) and
[E420Z's CEVA-X codec](https://github.com/E420Z/Dji-N3-G3-ceva-x-dsp-sdk-asm-dsm).
toolya — https://toolya.dev
