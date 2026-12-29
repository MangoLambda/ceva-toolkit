# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pinned OpenOFDM assembler and bounded transfers for the N3 worker."""
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import sys

PIN = "4790ad2bd8a533cefb4eb6c18c078f6cf300b849"
if not os.environ.get("OPENOFDM"):
    raise ImportError("Set OPENOFDM to the OpenOFDM source directory. See README.md.")
DSP = Path(os.environ["OPENOFDM"]) / "dsp"
for name, expected in {
    "dsp_container": "0117b87901c2588ea19feb284423618eb96b8622fafecf45d3cc36ccb31b47e8",
    "ceva_asm": "be3cf183a7441eacc7d294937b67766c3d77266698aac78b95b45839497ec744",
    "ceva_sim": "553294f11bfec0ed770c15904479abb6e59abbfb5715f5b832c59785dbc29507",
}.items():
    path = DSP / (name + ".py")
    if not path.is_file() or hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest() != expected:
        raise ImportError(f"Expected {path} from OpenOFDM {PIN}. See README.md for OPENOFDM.")

sys.path.insert(0, str(DSP.resolve()))
import ceva_asm as ca
import ceva_sim as cs

DMA_POLLS = 4096


@dataclass(frozen=True)
class SimMap:
    origin: int
    entry: int
    raw: int
    sums: int
    output: int
    control: int

# External buffers are synthetic addresses in a sparse memory model.
N3_SIM = SimMap(0x2C0, 0x2D0, 0x20000, 0x24000, 0x26000, 0x27000)
# Dedicated wide image keeps the full raw block and speculative loads
# below 0x28000. No live sum buffer. The two images are mutually exclusive.
N3_WIDE = SimMap(0x2C0, 0x2D0, 0x20000, 0x28000, 0x29000, 0x28000)
STREAM_INPUT, STREAM_OUTPUT = 0x130000, 0x140000


def emit_idle_check(a, command):
    a.mov12_r(command, "r1")
    a.nop(2)
    a.cpm_in(1, "g1")
    a.nop(6)
    a.tsts_bit(1, 29, "prs0")
    a.nop(2)
    a.br("fault", cc="prs0")
    a.nop(2)


def emit_wait(a, label):
    # Count the attempts before reading status. A transfer can become
    # idle on the last permissible poll, including the DONE reply DMA.
    # In that case the worker must continue to listen for RUN or STOP.
    a.mov32_d(DMA_POLLS, 4)
    a.nop(6)
    a.label(label)
    a.cmp_eq_zero(4, pr=0)
    a.nop(2)
    a.br("fault", cc="pr0")
    a.nop(2)
    a.cpm_in(1, "g1")
    a.sub_imm(4, 1, 4)
    a.nop(5)
    a.tsts_bit(1, 29, "prs0")
    a.nop(2)
    a.br(label, cc="prs0")
    a.nop(2)
