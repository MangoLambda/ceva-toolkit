# CEVA arithmetic bench

The [example dashboard](evidence.html) shows one simulated pass of the 60 fixed cases, with all 1,280 words matching the scalar predictions. The [published examples](published.md) contribute 76 separate result blocks. **The release contains no new measurements from an N3.** Opening the dashboard, generating variants or importing a report does not access a device.

## Start with a host database

Run from the checkout with Python 3.10 or newer. Keep the database and reports on the host. Use a new database for each suite revision.

```sh
python -m ceva_toolkit hardware plan --json
python -m ceva_toolkit hardware init --db lab.sqlite
python -m ceva_toolkit hardware simulate --db lab.sqlite --html bench.html
python -m ceva_toolkit hardware rehearse --db lab.sqlite --html rehearsal.html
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

## What the monitor exercises

The offline `rehearse` command links the actual client and server over an ephemeral IPv4 loopback connection. CevaSim supplies the fixture responses. A rehearsal checks all 60 cases and is always recorded as **mock**. It requires no ADB, USB, serial driver or native build.

The [native integration tests](../tests/test_bench_native.py) compile the C controller and run the binary protocol through a [mock fixture](../tests/native/README.md). The fixture contains synthetic answers. The controller itself contains only input data, sizes and program identities. On a POSIX system with pySerial, a second test sends all 60 cases through a virtual serial port. These checks validate communication, comparisons and failure handling. They cannot measure a DSP or establish physical stock recovery.

```sh
python scripts/bench_tables.py --check
python -m unittest discover -s tests -p "test_bench*.py" -v
```

Use a C99 compiler or a Visual Studio developer shell. Set `CEVA_REQUIRE_NATIVE=1` to make a missing compiler an error in automated checks.

## Optional attended RAM-only bench

**The monitor is included. A physical N3 adapter is still required.** The toolkit defines a serial protocol for an isolated lab fixture. We have not established support for this protocol on stock goggles. No test starts when USB is connected. Root access confirms only the Android shell identity.

| Component | Responsibility |
|---|---|
| [Host client](../ceva_toolkit/monitor.py) | USB identity, database reservation, case order, results and recovery receipts |
| [Monitor](../ceva_toolkit/bench_server.py) | One attended session, manifest validation, first mismatch stop and client disconnect handling |
| [Serial link](../ceva_toolkit/bench_link.py) | Local port, 115,200 baud, 8N1, bounded requests and CRC checks |
| [Portable C controller](../bench/README.md) | Resident test selection, guarded scratch, completion, readback and recovery state machine |
| Board integration still required | Independent fixture identity, watchdog, status, exclusive ownership, resident test execution, fresh buffer reads, STOP, release and verification through the [hardware interface](../bench/ceva_bench.h) |

The seven ISA1 variants and the 60 resident tests are separate interfaces. A batch of ISA1 rows belongs in `import-isa1`. It cannot substitute for a fresh monitor readback. The toolkit has no code loading operation. Having code present in RAM alone does not supply the hardware callbacks.

`python -m ceva_toolkit hardware check` explicitly requests a read-only USB identity check. It requires ADB, one authorized USB target, UID 0, a supported ZV300 product, module build `10.00.59.41` and incremental build `29024`. It does not establish DSP access.

Only use the physical commands with an independently reviewed volatile-only fixture on an isolated, attended bench. Confirm the dedicated port belongs to the intended fixture and that the fixture controls the same target as the USB connection. The PC cannot establish that mapping from a serial port name. The build digest is the expected SHA-256 of the reviewed fixture build. Its self-reported value cannot authenticate a malicious peer or prove that a third-party implementation avoids persistent writes. The fixture must enforce volatile operation, exclusive access, an independent watchdog, disabled radio transmission and idle DMA.

### Operator sequence for a compatible fixture

Install the optional host serial dependency with `python -m pip install ".[bench]"` and initialize the host database first. In the first terminal run the following command with the fixture's local port and build digest. The monitor prints a loopback port and a random, single-use session ID. It accepts one connection for up to 90 seconds. Only an exact inspect request for that session can open the designated serial port.

```text
ceva hardware monitor --serial-port PORT --monitor-sha256 BUILD_DIGEST --attended-ram-only
```

Use the printed values in the second terminal on the same PC. The existing client also supports independent v1 monitors that generate their session on the client side. Omit `--session` only for such an external monitor.

```text
ceva hardware run --db lab.sqlite --monitor-port LOOPBACK_PORT --session SESSION_ID --monitor-sha256 BUILD_DIGEST --attended-ram-only --html measured.html
```

The [host protocol](../ceva_toolkit/monitor.py) uses one JSON object per line on IPv4 loopback with a five-second reply deadline and an 8 KiB reply limit. Each request includes the ABI, profile, suite digest, fresh session, USB transport ID and operation. The response must echo the request, identify its origin and provider, and supply exactly the [required acknowledgments](../ceva_toolkit/ram.py).

1. `inspect` confirms baseline state. The host records a pending attempt before `acquire`.
2. Each `case` specifies a sequence, a fixed case ID and its program digest. The monitor must use the matching manifest. The host sends no executable, address or arbitrary command. It checks complete input and output readbacks, guards, a session-specific echo and unwritten markers before comparing lanes. A physical mismatch ends the sequence immediately.
3. The host requests `stop`, `release` and `verify` even after an acquisition or job error, then repeats the USB identity check. A valid partial run ending in a mismatch can be recorded only after recovery. An incomplete exchange never becomes a successful hardware observation.

**If recovery is uncertain, stop testing.** Preserve the database. Use the bench's independent recovery procedure and confirm stock ownership and idle state before any further work. The monitor attempts all remaining cleanup steps on a lost client. The controller also handles expired leases and broken links. A failed recovery step stays uncertain even if a later step succeeds. The host serializes reservations in the same database and blocks further physical runs there while a hardware attempt is unresolved. This database check cannot enforce exclusivity across separate hosts or files. There is no automatic retry or override.

## Audit a result

The [SQLite schema](../ceva_toolkit/evidence.sql) separates attempts, completed sessions, observations, imported batches and published claims. The [reporter](../ceva_toolkit/evidence.py) rechecks stored records against the installed suite and recomputes numerical differences. Digests detect inconsistencies. They do not provide a signed chain of custody. Use the CLI to check a database before querying it directly.

```sql
SELECT * FROM coverage ORDER BY origin, instruction, kind;
SELECT count(*) FROM hardware_results;
SELECT state, count(*) FROM attempts GROUP BY state;
```

Exit code 0 indicates command success. Check the summary for prior mismatches. Code 1 indicates an error, 2 invalid CLI arguments, 3 a new numerical disagreement and 4 a report with pending recovery. An interrupted run may return an error before report generation. Inspect recovery status with `hardware report`. Keep private logs, databases and device-specific files outside version control.
