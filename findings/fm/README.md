# CEVA24 receiver results

```sh
python -m ceva_toolkit benchmark --html wide.html --trace trace.json
python -m ceva_toolkit profile trace.json --json wide.json
```

Both synthetic jobs process 1,920 samples with four simulated busy polls per transfer. The [reference](../../vendor/ceva24/reference.py) checks combined IQ, FIR history, FM samples, sync tags, anchor and feedback. The benchmark checks the final fingerprint, program size and issue count. Open the generated report locally and follow [the profiler guide](../../docs/profiling.md).

| Cumulative change | 10 MHz packets | 20 MHz packets | Wide PMEM bytes |
|---|---:|---:|---:|
| CEVA23 baseline | 19,330 | 21,814 | 6,080 |
| Schedule previous packing with next gather | 18,801 | 21,106 | 6,080 |
| Rescale correlation products for multiplier mode zero | 18,537 | 20,842 | 6,048 |
| Move selected FIR products before alignment | 18,425 | 20,730 | 6,112 |
| Stream phase powers and delay angle correction | 18,186 | 20,491 | 6,144 |

The 20 MHz result saves **1,323 packets (6.06%)** over CEVA23. It fills the entire 6,144-byte program allocation. The wide trace has 27,122 slots, 1,497 NOPs and 15,711 VB operations. At one VB operation per packet, 12,000 packets requires eliminating or relocating at least 3,711 VB operations. This bound ignores additional constraints. The dependency model estimates a lower bound of 16,169 packets for the current register assignments and packet grouping.

Combining uses 7,976 packets and phase uses 6,754. Of those phase packets, 6,430 issue a VB operation. First look for exact signed byte averaging, saturating packing, conditional negation or alternatives that share shifts and adds. Check each proposal on both sides of the vector-unit boundary. A useful byte mean returns floor((a+b)/2) without cross-byte carries, including −128 and −127. The [contracts](../n3/contracts.csv) include exhaustive comparisons.

## Historical experiments

[Controlled builds](identities.csv), [paired comparison](comparison.csv), [region breakdown](packets.csv) and [schedule audit](audit.txt) record the earlier work. Only the final CEVA24 synthetic worker ships here. The earlier CEVA22 phase baseline used 7,116 packets. Reducing the eight CORDIC rotations to seven saved 660 further packets but changed **38,753 of 153,600** FM bytes. The shipped worker retains all eight rotations.

[Accuracy measurements](accuracy.csv) and [replay results](splitwire.csv) cover the earlier five-recording evaluation and 210 tagged jobs. Recorded wide replay duplicated narrow inputs. Independent simulated wide pairs exercise another case. The repository retains the measurements without distributing recordings. This benchmark can verify bit equivalence on its synthetic inputs. Actual processing time, video quality and the 125 µs cadence or sub-131 µs stage target remain unverified on hardware.
