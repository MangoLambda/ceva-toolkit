# Native controller fixture

This host-only program links the [fixed controller](../../bench/ceva_bench.h) to an in-memory test double. Its sole input is a stream of fixed 90-byte CBQ1 frames on standard input. Replies on standard output always identify the mock origin and use a build ID of 32 bytes of `0x4d`. Each reply is flushed immediately. Windows uses binary pipe mode. Standard error contains a single callback name per line, excluding clock reads. No session IDs, inputs or results are logged.

Build from the repository root into an existing test directory. Use the generated [answers.h](answers.h) only in this host test.

```sh
cc -std=c99 -Wall -Wextra -Werror -Ibench tests/native/fixture.c bench/ceva_bench.c bench/ceva_service.c -o out/fixture
```

The fixture checks callback ordering, time bounds, slot order, each resident program digest, guarded input and output sizes, guard values and initial blank result rows. It copies the current completion token from the input and returns precomputed synthetic answers. These tests exercise framing, checks and recovery. They do not establish arithmetic behavior or hardware timing.

## Fault injection

Pass one of the following names as the only argument. Omit it or use `ok` for the basic frame loop. Use `service` for the complete service loop with fragmented transfers. Its blocking test pipes require a supervised test process. Each process handles one session.

| Argument | Behavior |
|---|---|
| `inspect`, `busy` | Fail the initial status read or report no idle state. |
| `acquire`, `start`, `readback` | Fail the corresponding callback. |
| `wrong_program` | Change one bit in the resident digest before checking it against the controller's requested slot. |
| `timeout`, `clock` | Report a failed wait or advance the mock clock past that callback's budget. |
| `dma`, `halt` | Withhold DMA idle or HALTED status after the wait. |
| `stale`, `guard`, `input` | Alter the completion echo, trailing output guard or first input data byte. |
| `blank`, `poison` | Return an unwritten first word or the initial value of the first result register. |
| `mismatch` | Change only the low bit of the first result word in the first case. |
| `stop`, `release`, `verify` | Fail the named recovery action. |
| `disconnect`, `idle` | End the stream after the acquire reply or simulate an expired lease through the controller tick. |

End of input and partial frames both invoke `cb_disconnect`. An incomplete frame, transport error or unconfirmed recovery yields exit code 1. Bad arguments or initialization failure yields 2. Controller-level failures are encoded in replies, including when the process exits normally after successful recovery.
