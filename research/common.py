# SPDX-License-Identifier: AGPL-3.0-or-later
"""Use the toolkit's pinned decoders. No device transport."""
from pathlib import Path
import hashlib
import sys

if not __debug__:
    raise RuntimeError("Run Python with assertions enabled to validate the survey.")

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
SDK = ROOT / "vendor"
OFDM = SDK / "openofdm"
PIN = "4790ad2bd8a533cefb4eb6c18c078f6cf300b849"
sys.path[:0] = [str(OFDM / "dsp"), str(SDK)]
import ceva_asm as ca
import ceva_sim as cs
import cevax
import dsp_container
import arith


def sha(data):
    return hashlib.sha256(data).hexdigest()

def cells(words):
    return " ".join(f"{w:04X}" for w in words)

def require(ok, msg):
    if not ok:
        raise ValueError(msg)
