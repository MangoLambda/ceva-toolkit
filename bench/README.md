# Resident-test controller

The [C99 controller](ceva_bench.c) runs a fixed sequence of 60 already-resident arithmetic self-tests through the [fixture interface](ceva_bench.h). It has no loader, arbitrary address field, program upload operation, device-specific driver, persistent storage or operating-system dependency. The physical fixture must independently provide the resident tests, isolated volatile scratch, an exclusive lease, hard interlocks and autonomous recovery. A controller build alone cannot run tests on goggles.

The [host test fixture](../tests/native/README.md) exercises the controller with synthetic answers in memory. It always reports the mock origin. The controller includes only [the generated input table](ceva_cases.h) with the suite identity, input prefixes, buffer lengths and expected resident program digests. The answer table belongs exclusively to the host test. From the repository root, `python scripts/bench_tables.py --check` verifies the generated files.

## Single-session service

[ceva_service.h](ceva_service.h) provides `cb_serve(&hal, &stream)` for one connection. Supply the reviewed fixture interface and two bounded byte-stream callbacks. Each callback receives an opaque context, buffer, maximum transfer size and timeout in milliseconds. Return the positive byte count, zero for an empty poll, or a negative value on EOF or error. Short transfers resume at the next byte. The [service](ceva_service.c) makes no operating-system calls and never reopens a connection.

Each stream poll lasts at most 50 ms. The service checks the controller on idle and fragmented input, limits frame assembly to 500 ms from first data, and bounds the entire reply write to 500 ms. Oversized callback results, stalled clocks, partial EOF and transport failures terminate the connection with cleanup. The service owns fixed request, reply and controller storage on the stack. Budget for those objects plus the controller's 1,024-byte job scratch and callback stack requirements.

| Return value | Caller action |
|---|---|
| `CB_SERVICE_OK` | Close the transport. The ordered session reached VERIFY. Check host observations for arithmetic differences. |
| `CB_SERVICE_ABORTED` | Close the transport and discard the partial session. No outstanding recovery failure was observed. |
| `CB_SERVICE_UNCERTAIN` | Close the transport and keep the fixture isolated until independent recovery checks succeed. |

The service handles the controller calls below. Its [in-memory tests](../tests/native/service_test.c) exercise partial transfers, timer wrap, timeouts, lost interlocks, interrupted sessions and ambiguous recovery. Compile from the repository root into an existing test directory.

```sh
cc -std=c99 -Wall -Wextra -Werror -pedantic -Ibench tests/native/service_test.c bench/ceva_bench.c bench/ceva_service.c -o out/service_test
out/service_test
```

## Integration contract

1. Allocate a fresh `cb_controller` for one connection. Configure a trusted `cb_hal` locally. Use its own provider build digest and fixed origin. The mock identity is 32 copies of byte `0x4d`. Physical providers require a separately reviewed identity and a trusted link. A digest reported by the provider does not authenticate its hardware.
2. Require `cb_init` to return zero. Serialize all calls. Supply `cb_exchange` with exactly one 90-byte request and capacity for 1,054 response bytes. Send only the returned length. A zero length means close the transport. Do not scan a broken stream for another frame or retry a case.
3. Call `cb_tick` at least every 100 ms between frames, including while waiting for a partial frame. Poll or time out the transport instead of blocking indefinitely on input. A nonzero tick result terminates the connection. Call `cb_disconnect` on every exit, including short reads, failed writes and cable loss. It attempts outstanding cleanup steps and reports any unconfirmed recovery.
4. After an uncertain recovery, isolate the fixture and verify its state independently. The integrating application must retain this lockout across connections. Never reset the controller to clear a pending or uncertain lease.

The clock is an immediately available monotonic millisecond counter modulo 2³². Each other HAL callback must return within **200 ms**, including hardware failure paths. The controller checks elapsed time when each callback returns. It cannot preempt a blocked callback. A worst-case request can involve six foreground callbacks and six recovery callbacks, for 2.4 s total callback budget. This leaves margin within the [host's 3.5 s deadline](../ceva_toolkit/bench_link.py) for a 115,200 baud link and processing. The idle deadline is 10 s. A hardware watchdog independent of the host, serial loop and controller task must autonomously recover abandoned ownership even when those components stop running. Neither the host timeout nor `cb_tick` substitutes for that watchdog.

### Fixture responsibilities

Every status check requires positive confirmation of volatile-only operation, watchdog protection, disabled radio transmission and idle DMA. Inspect, the check preceding acquire, release and final verification additionally require stock ownership, idle state, availability and no active lease. Acquired state requires exclusive ownership, ready vector units and no stock owner. After wait and readback the DSP must also be halted. STOP requires exclusive ownership and a confirmed halt. Keep transmission disabled and enforce interlocks in the fixture throughout, even between status calls.

The HAL `start` callback must first confirm the resident slot's identity against the supplied 32-byte digest. It must refuse a missing or different resident test. Copy only the complete fixed scratch buffers to isolated volatile storage. The callback receives no executable payload. Start and wait must associate the completion with this particular invocation. Read back both fresh buffers after halt. Fully populate all requested bytes before returning success. No HAL callback may retain controller buffer pointers. RELEASE must retire the lease, clear scratch and restore the stock owner. VERIFY must check that state independently. All cleanup actions must remain safe after a failed or ambiguous earlier action.

## Frame format

Multibyte integers are little-endian. The transport carries one request and one reply at a time. Each ends with a four-byte IEEE CRC-32 over all preceding frame bytes, equivalent to `zlib.crc32`. The CRC detects transmission errors. Trust in the fixture and transport is a separate prerequisite.

| Offset | Request | Reply |
|---:|---|---|
| 0 | ASCII `CBQ1` | ASCII `CBR1` |
| 4 | Fresh nonzero 16-byte session | Echoed session |
| 20 | Operation byte | Echoed operation |
| 21 | Case sequence or 255 | Echoed sequence |
| 22 | 64-byte challenge, zero outside case | Status byte |
| 23 | Within challenge | Origin byte, 0 mock or 1 physical |
| 24 | Within challenge | Two-byte payload length |
| 26 | Within challenge | Payload of 0–1,024 bytes |
| End | CRC at offset 86 | CRC at offset 26 plus payload length |

| Operation | Code | Successful response |
|---|---:|---|
| Inspect | 1 | Suite digest followed by provider build digest, 32 bytes each |
| Acquire | 2 | Empty |
| Case | 3 | Actual input buffer followed by actual output buffer, including guards |
| STOP | 4 | Empty |
| Release | 5 | Empty |
| Verify | 6 | Empty |

Start with inspect and acquire. Cases run in ascending order from 0 through 59. Each requires a distinct nonzero challenge from the [host manifest](../ceva_toolkit/ram.py). The controller rejects reuse within its session. The host is responsible for cross-session freshness. STOP can follow acquisition or any completed case. Follow it with release and verify. The [host bridge](../ceva_toolkit/bench_server.py) compares numerical outputs and stops at the first divergence. A valid case reply establishes completion and structural checks. It can still contain an arithmetic mismatch.

Status 0 indicates success. Status 1 indicates rejection. Status 2 indicates unconfirmed recovery. Rejections carry no payload. Once acquisition is attempted, a controller error immediately attempts every remaining cleanup action, including release and verification after a failed STOP. If automatic recovery succeeded, the host may obtain the corresponding ordered cleanup receipts once without repeating the physical actions. Any failed recovery step latches uncertainty for the rest of the session. A final successful status check cannot clear it.

### Scratch checks

Each row is 64 bytes. Inputs comprise an `A5` guard, vectors v0 and v1, destination poison vectors, the session challenge and a trailing `A5` guard. Outputs comprise an `A5` guard, one to four result rows, a completion echo and another `A5` guard. Before each test, output result and echo rows are filled with `CC`. The controller checks the entire input for drift, both output guards, the completion echo, unchanged destination poison words and unwritten `CCCCCCCC` words. Output sizes are 256–448 bytes. The corresponding inputs are 128 bytes larger.

See [the vector design](../docs/vectors.md) for the numerical oracle and scheduling controls.
