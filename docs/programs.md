# Programs and fixtures

## Source

Use UTF-8 files with an `.s` or `.asm` suffix. Each line contains a label, a directive or one packet. Put labels on lines of their own and use `//` for comments. A single semicolon separates statements. Two semicolons start a comment. `#` introduces an immediate.

The assembler accepts [E420Z text](../vendor/cevax/codec.py) and single-instruction [OpenOFDM encoder calls](../vendor/openofdm/dsp/ceva_asm.py) with literal string, integer, boolean and `None` arguments. The parser does not evaluate Python expressions. Search `python -m ceva_toolkit docs vadd16` for examples. Debug a standalone instruction before adding parallel siblings with `||`.

The E420Z two-pass layout uses 16-byte lines. Instructions stay within a line, with NOPs inserted if necessary. `.align` starts the next line. `.cells` takes 1 to 8 hex halfwords in execution order. `.mem` reverses the listed halfwords. Explicit cells preserve unknown encodings without assigning semantics. The toolkit checks duplicate labels, invalid cells and known loop-tail problems. Five of the 35 community programs deliberately exercise layouts that the strict wrapper rejects. The [research loader](../research/README.md) can inspect all 35 through the upstream layout interface.

## Binary representation

The default binary consists of complete 16-byte PMEM fetch lines containing eight little-endian halfwords in reversed execution order. The byte PC advances in logical order. Use `--base 0x1000` consistently for assembly, decoding and simulation at a different aligned origin. `--cells` selects little-endian halfwords in execution order for binary input or output. The CLI accepts raw programs. The research workbench provides the separate container reader.

```sh
python -m ceva_toolkit asm examples/iq.s -o iq.bin
python -m ceva_toolkit disasm iq.bin --json
python -m ceva_toolkit disasm iq.bin --source
```

The last command emits exact `.cells` fragments with decoded comments for a complete, well-framed image. Decoded strings can differ between tools or have more than one encoding. Save the emitted source as UTF-8 to reassemble it. The listing includes padding after a halt. Dynamic simulation stops at the halt.

## Input and observed state

```json
{
  "registers": {"r0": "0x100", "a0": 0},
  "memory": {"0x100": "01000000"},
  "read": {"0x100": 4},
  "expect": {"0x100": "01000000", "r0": 256}
}
```

All fields are optional for simulation. Register names are `v0..v15`, `vc0..vc3`, `r0..r7`, `g0..g7` and `a0..a15`. Supply 16 packed 32-bit words per vector. `v12..v15` denote `vo0..vo3`. Complex samples put the signed real halfword low. Integers can be unsigned words or signed 32-bit values. A string with a `0x` prefix is also accepted. Memory data is in increasing byte order. Each declared read window is bounded to 1 MiB.

`verify` requires at least one expected result and checks exactly the listed registers or memory windows for each program. It makes no claim about unobserved state or untested inputs. `simulate` emits all modeled general registers, declared memory windows, halt status, packet count and checked outputs. Its `--trace FILE` option records the PC and normalized slots in issue order. A normal execution can also end by falling off the supplied image. The default bound is 100,000 packets. Use `--limit N` to change it.

## Model boundaries

The mixed assembler checks whether each packet splits back into the operations that were requested. It rejects duplicate execution units, control flow in bundles and several mode-setting combinations. Some otherwise legal hardware packets are outside this subset. Shared extension tails and prefixes can change a sibling operation. Reassemble and inspect the listing after edits.

The runner enforces the simulator's strict timing checks and blocks known gaps including ignored link-register stack operations, short relative calls, extended compares, unsupported delay-slot behavior and out-of-model loop sources. The community model is incomplete. Use independent vectors for arithmetic, branch behavior, overflow, saturation and mode transitions. Run trusted, bounded kernels and keep machine-specific experiments separate.
