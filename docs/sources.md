# Source provenance

Each modified dependency has a public GitHub fork with a `ceva-toolkit-v0.1` branch. The toolkit includes a small source snapshot per dependency so a clone runs offline. [sources.lock.json](../sources.lock.json) records the original revision, fork commit, source and local paths, Git blob IDs and LF-normalized SHA-256 hashes.

| Upstream revision | Fork revision | Local files and changes |
|---|---|---|
| [OpenOFDM 4790ad2](https://github.com/OpenOFDM/openofdm/tree/4790ad2bd8a533cefb4eb6c18c078f6cf300b849) | [a1738ba](https://github.com/MangoLambda/openofdm/tree/a1738baf11eb3284e6c7fb5195aba5a95cf81e1f/dsp) | [Trace interface](../vendor/openofdm/dsp/ceva_trace.py) for packet boundaries, normalized slots and unknown cells. The original three benchmark modules remain byte-identical. |
| [E420Z 71dff17](https://github.com/E420Z/Dji-N3-G3-ceva-x-dsp-sdk-asm-dsm/tree/71dff17e6c311241040215ccd0bdf63d49acd55c) | [09e8e8d](https://github.com/MangoLambda/Dji-N3-G3-ceva-x-dsp-sdk-asm-dsm/tree/09e8e8d98ca45a1e27864cd9c73b335c0854ccdf) | [Codec](../vendor/cevax) and [35 source examples](../vendor/examples). A callback for packet assembly, layout checks, comma spacing and corrected absolute branch addressing. |
| [Tinkerglass Analog dbc0350](https://github.com/tinkerglass-org/tinkerglass-mod-analog/tree/dbc0350b37caee41b86cf798416254bb7f9ebe20) | [02b41a1](https://github.com/MangoLambda/tinkerglass-mod-analog-contrib/tree/02b41a1fa54c413fe6890f95e87462c3b5465990/tools/ceva24) | [CEVA24](../vendor/ceva24), a portable emitter, independent scalar reference, synthetic job and tests. |

`python scripts/check_sources.py` verifies all 64 files locally. With `--remote` it also reads the three public Git trees from GitHub and compares the blob identities. The fork branches can advance without changing the pinned snapshot.

The public [OpenDJI tables](https://github.com/LAP87/OpenDJI/tree/6016ce701bf4f62ebef1c84f0d319228b0af5495/findings/dsp/data) and [seewa-eks comparisons](https://github.com/fxsheep/seewa-eks/tree/6c4a945db3b9360e7325c291bf3e0d9f543154c1) are unmodified references. The [research manifest](../research/sources.py) records revision identities, paths and digests. The atlas also uses the separately pinned G3 study. The public repository contains original analytical results and references, with the external tables fetched only on explicit request.

## Attribution

The toolkit and its original changes use AGPL-3.0-or-later. Preserve [NOTICE](../NOTICE), the [E420Z license](../vendor/cevax/LICENSE), [OpenOFDM notices](../vendor/openofdm/NOTICE) and [third-party notices](../vendor/openofdm/THIRD-PARTY-NOTICES), and the [Analog license and credits](../vendor/ceva24/THIRD-PARTY.md). OpenOFDM's assembler, simulator and container sources by earlynerd and contributors are individually marked MIT. The trace adapter is MIT. See the [MIT terms](../vendor/ceva24/THIRD-PARTY.md#mit-license). Upstream notices describe their larger parent projects, including components outside this distribution.

toolya — https://toolya.dev
