# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fixed arithmetic jobs for an isolated CEVA bench with a volatile register ABI.

No device transport lives here. The monitor supplies two local scratch pointers.
Only the named fixtures compiled into this module can become bench jobs.
"""
from dataclasses import dataclass
from functools import lru_cache
from hashlib import sha256
import json
import struct

from . import program, vectors
from .backend import asm

ROW = 64
GUARD = bytes([0xa5]) * ROW
BLANK = bytes([0xcc]) * ROW
PROFILE = "zv300/01.00.0900"
ABI = "ceva-vector-ram/1"
ACK = {
    "inspect": dict(volatile_only=True, stock=True, idle=True, dma_idle=True,
                    exclusive_available=True, watchdog=True, radio_tx_disabled=True),
    "acquire": dict(exclusive=True, dma_idle=True, vectors_ready=True),
    "case": dict(halted=True, dma_idle=True),
    "stop": dict(stopped=True, dma_idle=True),
    "release": dict(stock=True, scratch_released=True),
    "verify": dict(stock=True, idle=True, dma_idle=True, exclusive=False),
}
ALLOWED = frozenset({
    "nop", "halt", "VB.vlbf", "VB.vmovi", "VB.vadd16", "VB.vsub16", "VB.vadd32",
    "VB.vsub32", "VB.vxor", "VB.vand", "VB.vshift", "VB.vshiftw", "VB.vaddsub16",
    "VB.vswasw", "VA.vmpyxp",
})


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)


def digest(obj):
    return sha256(canonical(obj).encode()).hexdigest()


def _compile(case):
    fixture = case["fixture"]
    ins, outs = fixture["registers"], fixture["expect"]
    if not set(outs) <= set(ins) <= {f"v{i}" for i in range(6)}:
        raise ValueError("unexpected fixture registers")
    slots = [op.split("{")[0].split()[0] for p in program.listing(program.assemble(case["source"]))
             for op in p["slots"]]
    if not set(slots) <= ALLOWED or slots.count("halt") != 1:
        raise ValueError(f"unapproved body for {case['id']}")
    body, halt = case["source"].strip().rsplit("\n", 1)
    if halt != "halt":
        raise ValueError("missing terminal halt")
    # r0 and r1 are initialized by a monitor. No physical addresses, DMA,
    # branches, interrupts or control-plane operations occur in the program.
    lines = ['enc_sc_lbf(1, "vux")', "nop", 'enc_sc_lbf(12, "stride0")',
             'enc_sc_lbf(0, "stride1")', 'enc_mov32_r(64, "s0")', *(["nop"] * 6)]
    for reg in [*sorted(ins), "v10"]:
        lines.append(f'enc_vlddw(0, {reg[1:]}, mode="s0")')
    # Preserve the original case's alignment and all modeled dependencies.
    lines.extend(["nop"] * 6 + [".align", body])
    for reg in [*sorted(outs), "v10"]:
        lines.append(f'enc_vstdw({reg[1:]}, 1, mode="s0")')
    lines.extend(["nop"] * 6 + ["halt"])
    words = program.assemble("\n".join(lines))
    image = program.image(words)
    if len(image) > 512:
        raise ValueError("program exceeds volatile bench limit")
    return image


@lru_cache(maxsize=1)
def _build():
    images, cases = {}, []
    for item in vectors.cases():
        name = item["id"]
        if name in images:
            raise ValueError("duplicate case")
        image = _compile(item)
        images[name] = image
        cases.append(dict(id=name, instruction=item["instruction"], kind=item["kind"],
                          source=item["source"], metadata=item["metadata"],
                          initial=item["fixture"]["registers"], expected=item["fixture"]["expect"],
                          program_sha256=sha256(image).hexdigest(), pmem_bytes=len(image)))
    spec = dict(abi=ABI, profile=PROFILE, cases=cases)
    suite = digest(spec)
    return canonical(dict(suite=suite, **spec)), images, {r["id"]: r for r in cases}, suite


def manifest():
    return json.loads(_build()[0])


@dataclass(frozen=True)
class Job:
    name: str
    pmem: bytes
    inputs: bytes
    outputs: bytes
    registers: tuple[str, ...]


def challenge(suite, name, session_id):
    seed = digest([ABI, suite, name, session_id])
    return sha256(("first" + seed).encode()).digest() + sha256(("last" + seed).encode()).digest()


def job(name, session_id):
    """Construct a named job. No facility to pass instructions, addresses or operands."""
    _, images, index, suite = _build()
    if name not in index:
        raise ValueError("unknown conformance case")
    case = index[name]
    token = challenge(suite, name, session_id)
    regs = tuple(sorted(case["expected"]))
    data = b"".join(struct.pack("<16I", *row) for _, row in sorted(case["initial"].items()))
    return Job(name, images[name], GUARD + data + token + GUARD,
               GUARD + BLANK * (len(regs)+1) + GUARD, regs)


def extract(task, inputs, outputs):
    """Validate the entire input, both guards, completion echo and write coverage."""
    if type(inputs) is not bytes or inputs != task.inputs:
        raise ValueError("input or guard changed")
    if (type(outputs) is not bytes or len(outputs) != len(task.outputs)
            or outputs[:ROW] != GUARD or outputs[-ROW:] != GUARD):
        raise ValueError("wrong length or changed output guard")
    if outputs[-2*ROW:-ROW] != inputs[-2*ROW:-ROW]:
        raise ValueError("missing or stale completion echo")
    result = {}
    for i, reg in enumerate(task.registers, start=1):
        values = list(struct.unpack_from("<16I", outputs, ROW*i))
        initial = struct.unpack_from("<16I", inputs, ROW * (1 + int(reg[1:])))
        if any(value == before for value, before in zip(values, initial)):
            raise ValueError("result register still contains its initial poison")
        if 0xcccccccc in values:
            raise ValueError("unwritten output word")
        result[reg] = values
    return result


def simulate(task):
    """Model both guards and every memory access in a sparse CPU-only address space."""
    src, dst = 0x1000, 0x2000

    class MemoryChecked(program.Runner):
        running = False

        def read_u32(self, addr):
            if self.running and (addr % 4 or not src+ROW <= addr < src+len(task.inputs)-ROW):
                raise ValueError("read beyond inputs")
            return super().read_u32(addr)

        def write_u32(self, addr, value):
            if self.running and (addr % 4 or not dst+ROW <= addr < dst+len(task.outputs)-ROW):
                raise ValueError("write beyond outputs")
            return super().write_u32(addr, value)

    cpu = MemoryChecked(asm.unswizzle_128(task.pmem), 0, False)
    cpu.load_bytes(src, task.inputs)
    cpu.load_bytes(dst, task.outputs)
    cpu.sc[0:2] = [src+ROW, dst+ROW]
    cpu.running = True
    cpu.run(max_packets=256)
    cpu.running = False
    if not cpu.halted or cpu.sc[:2] != [src+len(task.inputs)-ROW, dst+len(task.outputs)-ROW]:
        raise ValueError("incomplete job")
    return cpu.dump_bytes(src, len(task.inputs)), cpu.dump_bytes(dst, len(task.outputs))
