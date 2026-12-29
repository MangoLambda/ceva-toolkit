# CEVA arithmetic bench

The [example dashboard](evidence.html) shows one simulated pass of the 60 fixed cases, with all 1,280 words matching the scalar predictions. The [published examples](published.md) contribute 76 separate result blocks. **The release contains no new measurements from an N3.** Opening the dashboard, generating variants or importing a report does not access a device.

## Start with a host database

Run from the checkout with Python 3.10 or newer. Keep the database and reports on the host. Use a new database for each suite revision.

```sh
python -m ceva_toolkit hardware plan --json
python -m ceva_toolkit hardware init --db lab.sqlite
python -m ceva_toolkit hardware simulate --db lab.sqlite --html bench.html
python -m ceva_toolkit hardware report --db lab.sqlite --json bench.json --html bench.html
```

Open `bench.html` locally. Select a case to compare every signed or hexadecimal lane, its inputs and the source. The [vectors](vectors.md) cover 20 arithmetic cases, 30 mode cases and 10 scheduling cases. A scheduling pass only shows that the selected operands agreed at the tested distance. The bench does not measure FM pipeline latency.

| Data in the report | What it establishes |
|---|---|
| Simulator | The wrapped job completed in CevaSim. Check the lane comparison for numerical agreement. |
| Mock | A protocol fixture exercised the host. |
| Reported | A separately captured ISA1 report passed the import checks. Its origin and memory lifetime remain unverified. |
| Hardware | The configured monitor returned a valid observation and confirmed recovery. The monitor and bench operator are trusted. |
| Published | An attributed external program declares these result words. See its source and timing caveats. |

## Keep an existing ISA1 worker intact

```sh
python -m ceva_toolkit hardware isa1 --out isa1-copies
```

The [generator](../ceva_toolkit/isa1.py) refuses an existing destination. Each new subdirectory contains **only** `arith.py`, with the case list and suite ID embedded. The command prints a SHA-256 digest for each file. Keep the original project unchanged. Each variant belongs in a separate working copy with the same ISA1 arithmetic interface. The source archive omits the surrounding worker. This command does not install or run anything.

| Variant | Cases | First case | Last case |
|---|---:|---|---|
| isa1-01 | 10 | vadd16 | vshiftw-lg-right1 |
| isa1-02 | 12 | vshiftw-ar-right15 | vmpyxp-m0-plain |
| isa1-03 | 12 | vmpyxp-m1-conj | vmpyxp-m8-plain |
| isa1-04 | 12 | vmpyxp-m9-conj | vmpyxp-m14-plain |
| isa1-05 | 6 | vmpyxp-m15-conj | va-vb-d6 |
| isa1-06 | 5 | vb-va-d3 | addsub-butterfly-d4 |
| isa1-07 | 3 | addsub-butterfly-d5 | pair-shift |

The [adapter test](../tests/test_isa1_adapter.py) exercises all seven modules at eight starting alignments. Each module returns through the surrounding worker, restores `vps0` to 1 and uses the same 16 rows of 16 words. Rows 0 and 15 are guards. Row 1 identifies the batch. Rows 2 through 13 hold register values in case order and XOR padding where needed. Row 14 is an XOR control. The tag identifies the test selection and repeats across runs.

For existing captures, supply one isolated text file per generation. Multiple files can be imported together.

```sh
python -m ceva_toolkit hardware import-isa1 --db lab.sqlite batch01.txt batch02.txt --html bench.html
```

The [parser](../ceva_toolkit/isa1_results.py) expects a successful narrow filtered control run, 2,624 matching FM bytes, STOP confirmation, all rows, completion and stock recovery. It rejects reused generations in this database, unknown tags, broken guards, unfilled outputs, mixed sessions and recovery warnings. A valid arithmetic disagreement remains visible in the report. An original ISA1 capture without the new batch tag cannot be relabeled as one of these tests. The database retains the generation digest and numerical payload. Raw logs and device identifiers stay out of the exported records.

## Optional attended RAM-only bench

**A compatible external monitor is required for automated physical measurements.** This repository provides the host client and a simulator. It does not provide an N3 monitor or a loader. No test starts when USB is connected. Root access alone only confirms the Android shell identity.

`python -m ceva_toolkit hardware check` explicitly requests a read-only USB identity check. It requires ADB, one authorized USB target, UID 0, a supported ZV300 product, module build `10.00.59.41` and incremental build `29024`. It does not establish DSP access.

Only use `hardware run` on an isolated, attended bench with an independently reviewed volatile-only monitor. Initialize the database first. The required options are `--db`, `--monitor-port`, `--monitor-sha256` and `--attended-ram-only`. The provider digest is a self-reported build identifier. This check cannot authenticate a malicious peer or prove that a third-party implementation avoids persistent writes. The monitor must enforce that property, exclusive access, a watchdog, disabled radio transmission, idle DMA and safe recovery independently of the host.

The [host protocol](../ceva_toolkit/monitor.py) uses one JSON object per line on IPv4 loopback with a five-second reply deadline and an 8 KiB reply limit. Each request includes the ABI, profile, suite digest, fresh session, USB transport ID and operation. The response must echo the request, identify its origin and provider, and supply exactly the [required acknowledgments](../ceva_toolkit/ram.py).

1. `inspect` confirms baseline state. The host records a pending attempt before `acquire`.
2. Each `case` specifies a sequence, a fixed case ID and its program digest. The monitor must use the matching manifest. The host sends no executable, address or arbitrary command. It checks complete input and output readbacks, guards, a session-specific echo and unwritten markers before comparing lanes. A physical mismatch ends the sequence immediately.
3. The host requests `stop`, `release` and `verify` even after an acquisition or job error, then repeats the USB identity check. A valid partial run ending in a mismatch can be recorded only after recovery. An incomplete exchange never becomes a successful hardware observation.

**If recovery is uncertain, stop testing.** Preserve the database. Use the bench's independent recovery procedure and confirm stock ownership and idle state before any further work. The host blocks further physical runs in a database with unresolved hardware attempts. There is no automatic retry or override.

## Audit a result

The [SQLite schema](../ceva_toolkit/evidence.sql) separates attempts, completed sessions, observations, imported batches and published claims. The [reporter](../ceva_toolkit/evidence.py) rechecks stored records against the installed suite and recomputes numerical differences. Digests detect inconsistencies. They do not provide a signed chain of custody. Use the CLI to check a database before querying it directly.

```sql
SELECT * FROM coverage ORDER BY origin, instruction, kind;
SELECT count(*) FROM hardware_results;
SELECT state, count(*) FROM attempts GROUP BY state;
```

Exit code 0 indicates command success. Check the summary for prior mismatches. Code 1 indicates an error, 2 invalid CLI arguments, 3 a new numerical disagreement and 4 a report with pending recovery. An interrupted run may return an error before report generation. Inspect recovery status with `hardware report`. Keep private logs, databases and device-specific files outside version control.
