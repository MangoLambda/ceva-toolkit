# N3 receiver measurements

One parallel packet computed 16 IQ power values, loaded the next 64-byte vector and advanced the input pointer by 64 bytes. All 20 joint trials agreed with their isolated power and load controls. This is a candidate for combining signal-strength estimation with streaming input. Its throughput in a receiver remains unmeasured.

The [filtered trials](receiver-trials.jsonl) let you check 590 observations and matched comparisons on a laptop. The [coverage table](hardware-coverage.csv) separately lists 3,156 normalized slot encodings with at least one accepted observation. Family names are working labels. Several encodings can describe the same operation with different operands.

## Reproduce the checks

Run in the repository root or the extracted research bundle with Python 3.10 or later. Only the standard library is required.

```sh
python -B scripts/check_n3_receiver.py
python -B -m unittest discover -s research -p test_n3_receiver.py -v
```

The [checker](../../scripts/check_n3_receiver.py) computes expected values from synthetic operands, marker controls and the tested fields. The [tests](../../research/test_n3_receiver.py) also change one observed result in every trial and require each change to fail. The tests run offline. They cannot verify the original device identity or issue instructions to a device.

## Arithmetic for a receiver

Each vector has 16 unsigned 32-bit words. For complex arithmetic, interpret the low and high halves of each word as signed 16-bit real and imaginary components. Here are four useful operations.

| Operation | Measured behavior | Example application |
| --- | --- | --- |
| VMPYXP | At vps0 = 0, `D6AD 001D 38E0` writes the scaled product of vi10 and the complex conjugate of vi0 to vo1. Both sources survived. | Multiply a sample by the conjugate of its predecessor before estimating phase change. |
| VSQAX and VSQACX | Five isolated overwrite forms returned the low word of I² + Q². Two accumulating forms added the old destination before taking the low word. | Compare antenna power or accumulate energy. |
| VADDINT | `BFF3 5960`, `BFF3 59A0` and `BFF3 59C0` read vi11, vo1 or vo2. They sum words 0–7 and 8–15 separately modulo 2³² into vo0 words 0 and 8. The other 14 words survive. | Reduce two groups of partial sums. Packed complex halves need separate treatment to avoid carries. |
| VCLR | `BFF4 559C` and `BFF4 55BC` zeroed vo0 and vo1 respectively while preserving the other observed row. | Reset working vectors. |

For inputs (a, b) and (c, d), the product uses `(ac + bd) >> 16` for the low half and `(bc − ad) >> 16` for the high half at mode zero. The shifts are arithmetic. The model retains the low 16 bits of each result. A separate product probe bracketed each scale change with a reference at shift 14. Tested vps0 values 0, 2, 5, 9 and 14 matched shifts 16, 15, 12, 10 and 5 respectively. At mode zero these probes leave clipping versus wrapping unresolved.

Three useful counterexamples are in the trial file.

- Two components of −32,768 give energy `80000000` in hexadecimal. Adding the old value 3 produced `80000003`. A signed saturating sum would differ.
- The first reduction returned `00008002` and `1D53032F` at words 0 and 8. A single sum over all 16 lanes missed both. The corrected run reused the program and inputs. The rejected run contributes no observations.
- The matched product uses an older vi9 destination as a reference for the new vo1 form. For two inputs of `80008000`, the measured result was `00008000`. The conjugate direction is tested separately with unequal inputs.

A conjugate product still needs an angle calculation for an FM discriminator. These data establish neither a dedicated atan2 or CORDIC instruction nor an end-to-end packet or cycle saving.

## What each JSON line measures

Rows are projections of synthetic experiments. A line can combine several jobs, so line counts differ from job counts. Values are unsigned low words except for the signed byte displacement in `predicted`. Each array contains 16 words. Boolean fields record control choices.

| Test | Rows | Readback and controls |
| --- | ---: | --- |
| conjugate | 20 | Two operand vectors and the observed product across two register forms. |
| scale | 60 | Two operands, reference product before, product in the selected mode, reference after restoration. |
| energy / accumulate | 36 / 16 | Packed input, old destination and resulting vector. |
| energy_load | 20 | Normalized members `AF78 107A` and `E741 C018 3801`. Compare vi10 and vi3 with both isolated controls and check the r3 change. |
| reduce | 38 | Source, old destination and all 16 destination words after reduction. |
| clear | 60 | Both observed rows before and after clearing one. |
| load | 120 | 63 forms. The checker decodes the signed displacement and compares the selected memory row, loaded vector and pointer change. Zero-step trials cannot determine update order. |
| store | 60 | Thirty matched input pairs. The source is x for vi0 and x XOR mask for vi11. The XOR belongs to setup. Check the stored row, preserved source and r0/r2 changes with s0 set to 64. |
| conditional_store | 100 | Six-job groups across 38 forms. Compare the enabled result to the scalar source and unflagged control to the accumulator. The disabled form preserves the old word and pointer. In ten groups the enabled source equals the pointer, so that readback is relative to its initial address. |
| branch | 60 | Six D4 comparisons. Omitting and restoring the comparison reversed the observed branch marker in 24 pairs. Twelve same-seed repeats exclude a simple toggle. The tested relations are signed positive, less than one and nonzero. |

The 129 subject encodings include one earlier product reference. The branch control names the omitted comparison in the encoding field. A packet row identifies both normalized members without distributing the program. All roles refer to these particular input sets, modes, placements and readbacks. Latency, hidden state, unobserved bits and arbitrary combinations remain open.

## Coverage and cutoff

Target N3 01.00.0900, input SHA-256 `b1b0892e62a2e37c89ad0a27ac0712d62c9768349c77e50bdd41ea90cf156eda`. The [initial screen](HARDWARE-SCREEN.md) and [inventory procedure](VALIDATION.md) explain the earlier baseline and why the unknown-only atlas has a different denominator.

| First accepted evidence | Standalone only | Both scopes | Packet only | Distinct total |
| --- | ---: | ---: | ---: | ---: |
| Before first verified software reboot | 1,993 | 105 | 0 | 2,098 |
| From that reboot onward | 876 | 18 | 164 | 1,058 |
| Combined | 2,869 | 123 | 164 | 3,156 |

The grouping uses the first accepted observation in either scope. Columns show all evidence available at publication. The three CSV flags record standalone evidence, joint packet evidence with isolated controls and first evidence after the cutoff. A packet-only result applies to the tested joint context. Of 18,538 encodings, 15,382 still lack either observation. The 1,058 additions include 411 branch forms, 171 LS0 store forms, 117 M0 adds and 63 LS1 vector loads.

The attended RAM-only campaign accepted 231 complete sessions of 60 jobs each, including 128 sessions after the cutoff. The 13,860 jobs returned 887,040 output words including controls. The private review checked archived programs, session identity, readbacks, stock restoration, agent, installed files and idle radio before export. The public files omit firmware, packet windows, device identifiers, live addresses, session logs and device adapters.

Eight acknowledged software reboots had a changed boot identity and a subsequent successful full rerun, for 480 accepted jobs already included above. One suite had two further missed starts before completion. Among 58 interruptions, 57 distinct raw programs were involved. The one repeated program had different inputs. No interrupted job earned credit. These records do not identify a reproducible instruction fault or show that a software reboot can recover a lost command channel.
