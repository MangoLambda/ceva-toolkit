# N3 hardware screen, 30 December 2026

On N3 firmware 01.00.0900, 29 complete RAM-only sessions sampled **800 previously unresolved standalone encodings**. The same normalized forms have 1,154 standalone occurrences across both code sections. The tests ran isolated targets with synthetic inputs. Location counts describe the firmware, not execution of those locations in the receiver.

The study used the [atlas input](summary.json) and a separate attended bench. The 1,740 accepted cases include 1,650 target jobs and 90 paired controls. All 111,360 output words matched, including diagnostics. The cumulative campaign comprises 5,760 cases in 96 complete sessions with 1,779 standalone encodings sampled at 2,848 sites. The separate original 60-case baseline is excluded.

| Panel | Target jobs | New encodings | Question |
|---|---:|---:|---|
| paired | 90 | 90 | Does the short move match its long control? |
| offset | 600 | 229 | Does the offset add or subtract, including aliases? |
| indexed | 600 | 268 | Which register is scaled and in what order? |
| wide | 180 | 90 | Which extension contributes to the low word? |
| prefix | 60 | 12 | Does a prefixed sum wrap or saturate? |
| stepbank | 60 | 60 | Can this register supply the predicted operand? |
| stepio | 51 | 51 | What is observable through register readback? |
| overflow | 9 | 0 | Do scaled sums wrap on overflow? |

## What changed

- For `B3C9 09A3`, x = `136AC587` and y = `FFEF8321` produced `26C50E2F` in hexadecimal. This fits 2x + y. The original x + 2y model predicted `1349CBC9`. Tested B3CB forms fit 4x + y. The nine overflow retests also distinguished wrapping low words from signed and unsigned saturation.
- `C9E9 0D0E 3A00` added 131,072 to `126AC591`, giving `126CC591`. Signed extension predicted `1268C591`. The move `CDEC 1000 3BFF` fit signed extension. The other 88 members of the wide panel still have ties.
- Eleven step-register writes cannot distinguish copy from low-half merge with these inputs. Two fixed-stride reads also fit a low-byte copy. All 13 remain ambiguous.
- The two wrong predictions prompted reruns with unchanged program bytes and stimuli. The original attempts and three interrupted sessions earned zero credit. A connection loss required separate fresh-boot verification before continuing. The final accepted session confirmed stock idle, agent running, installed files unchanged and temporary files removed.

The last two batches tested 1,564 predictions with 120 accepted cases. Sixty cases took 1.852 and 1.826 seconds inside the dispatch window, excluding setup and recovery. The paired-input reference median was 1.840 seconds. Among six panels with competing model tables, 502 of 960 slots could separate the same model pairs retrospectively. Repeats can still detect instability and missing hypotheses.

## Recheck the filtered summary

From the repository root, with Python 3.10 or later, run

```sh
python -B scripts/public_atlas.py --check
python -B scripts/check_n3_screen.py
python -B scripts/check_n3_screen.py --queue review.csv
```

The last command creates a new CSV and refuses to overwrite an existing file. It covers the 13,444 public atlas rows. See the [full procedure](VALIDATION.md) for the additional forms outside the atlas.

[hardware-screen.csv](hardware-screen.csv) has one example per encoding per panel. The nine overflow retests explain the 809 rows. Join on `scope` and `encoding`. The input columns x, y and n are decimal. The constant n includes the proposed sign. Arithmetic is modulo 2³². The measured low word is hexadecimal. `target_cases` includes repeated inputs, while `compatible_models` lists surviving panel labels separated by a vertical bar. Blank labels mean the panel used controls or a direct oracle without a competing model table. A single survivor establishes uniqueness only within the tested alternatives.

The checker verifies arithmetic examples, identities, counts and the atlas join. It cannot authenticate device origin, replay the omitted trials, or verify the private recovery receipts. It does not establish flags, upper accumulator bits, bundle execution, timing, a CORDIC replacement or receiver speedup. No firmware images, adjacent packet windows, session IDs, device logs or controller implementations are included.
