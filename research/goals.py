# SPDX-License-Identifier: AGPL-3.0-or-later
"""Scalar numerical contracts for assessing replacements. No opcode synthesis."""
import json
import os
import subprocess
import sys
from common import OFDM, SDK, require, sha
from itertools import product
import struct

def signed(x, bits):
    return ((x+(1<<(bits-1)))%(1<<bits))-(1<<(bits-1))

def average(a,b):
    return (a+b)//2

def clamp(x):
    return min(127,max(-128,x))

def turn(x,k,negative):
    # Shift before sign selection. Negative odd values expose a reversed order.
    return -(x>>k) if negative else (x>>k)

def phase_fold(x):
    return x if x>=0 else ~x

def delta(now,prior):
    return (now-prior)&255

def contracts():
    for name,domain,ref,alternative in [
        ("mean_s8",product(range(-128,128),repeat=2),average,lambda a,b:(a+b+1)//2),
        ("clip_s8",((x,) for x in range(-32768,32768)),clamp,lambda x:signed(x,8)),
        ("fold_s16",((x,) for x in range(-32768,32768)),phase_fold,abs),
        ("turn_s16",product(range(-32768,32768),range(1,8),(False,True)),turn,
         lambda x,k,neg:(-x if neg else x)>>k),
        ("delta_u8",product(range(256),repeat=2),delta,lambda p,q:max(0,min(255,p-q))),
    ]:
        out=bytearray()
        different=0
        example=None
        for args in domain:
            value=ref(*args)
            other=alternative(*args)
            out.extend(struct.pack("<h",value))
            if value!=other:
                different+=1
                if example is None:
                    example=(args,value,other)
        require(example is not None, "unhelpful numerical test")
        yield name,len(out)//2,different,str(example),sha(out)

def profile():
    """Measure a fresh synthetic CEVA24 job in an independent interpreter."""
    report = subprocess.check_output(
        [sys.executable, "-B", str(SDK/"ceva24"/"benchmark.py"), "--json"],
        env=dict(os.environ, OPENOFDM=str(OFDM)), encoding="utf8",
    )
    for result in json.loads(report)["results"]:
        require(result["verified"], "CEVA24 verification failed")
        for row in result["regions"]:
            ops = " ".join(f"{op}={n}" for op, n in row["operations"].items())
            yield result["mhz"], row["name"], row["packets"], row["nops"], ops
