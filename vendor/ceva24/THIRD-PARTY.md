# Credits and licenses

The experiment is part of Tinkerglass Analog under [AGPL-3.0-or-later](LICENSE).
Keep the project's [NOTICE](NOTICE) including toolya — https://toolya.dev,
[third-party notices](THIRD-PARTY-NOTICES) and [analog-n3 license](LICENSE.analog-n3).

The [OpenOFDM revision used here](https://github.com/OpenOFDM/openofdm/tree/4790ad2bd8a533cefb4eb6c18c078f6cf300b849/dsp)
credits earlynerd and contributors for the Sparrow2 DSP engine.
See its [NOTICE](https://github.com/OpenOFDM/openofdm/blob/4790ad2bd8a533cefb4eb6c18c078f6cf300b849/NOTICE).
The benchmark uses three Python modules individually marked MIT from this
revision, `ceva_asm.py`, `ceva_sim.py` and `dsp_container.py`. The Analog emitter
adapts the FE27 arithmetic, transpose, clamp and weight layout. The bounded
transfers in the simulator adapt the MIT DMA helpers.

The accompanying notices are inherited from Analog. This standalone test
omits the device integration components described in those notices.

## MIT License

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
