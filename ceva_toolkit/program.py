# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mixed source, packed images and bounded simulation for the Sparrow2 subset."""
import ast
from collections import Counter
import inspect
import re
import struct
from pathlib import Path

from .backend import asm, sim, trace, cevax


def _literal(node):
    value = ast.literal_eval(node)
    if type(value) not in (int, bool, str, type(None)):
        raise ValueError("expected a scalar literal")
    return value


def _call(text):
    """Read a single named public encoder call. Never evaluate source code."""
    call = ast.parse(text, mode="eval").body
    if not isinstance(call, ast.Call) or not isinstance(call.func, ast.Name):
        raise ValueError("expected enc_name(literal, ...)")
    name = call.func.id
    fn = getattr(asm, name, None)
    if not name.startswith("enc_") or not callable(fn) or name == "enc_vliw_hdr":
        raise ValueError(f"unknown single-instruction encoder {name}")
    if any(k.arg is None or k.arg == "parallel" for k in call.keywords):
        raise ValueError("use || between individual operations")
    args = [_literal(node) for node in call.args]
    opts = {k.arg: _literal(k.value) for k in call.keywords}
    if len(opts) != len(call.keywords):
        raise ValueError("duplicate keyword")
    params = inspect.signature(fn).bind(*args, **opts).arguments
    if params.get("parallel"):
        raise ValueError("use || to construct parallel packets")
    if name in ("enc_br_abs", "enc_call_abs") and not 0 <= params["addr"] <= 0xffffffff:
        raise ValueError("absolute target outside 32 bits")
    words = fn(*args, **opts)
    if not isinstance(words, list) or not words or asm.packet_word_len(words, 0) != len(words):
        raise ValueError(f"{name} is not a single packet")
    trace.packet_slots(sim.CevaSim(words), 0)
    return words


def encode_packet(text, pc, labels):
    """Callback for the two-pass layout engine. Labels are byte addresses."""
    try:
        if text.split()[0].lower() in (".cells", ".mem"):
            return cevax.layout._cells_of(text, pc, labels)
        ops = []
        for part in text.split("||"):
            part = part.strip()
            if not part:
                raise ValueError("missing operation beside ||")
            if part.startswith("enc_"):
                op = _call(part)
            else:
                op = cevax.encode(part, pc, labels)
            ops.append(op)
        packed = asm.bundle_vliw(ops, pc)
        if len(ops) > 1:
            width, decoded = trace.packet_slots(sim.CevaSim(packed), 0)
            if width != len(packed) or Counter(map(tuple, ops)) != Counter(map(tuple, decoded)):
                raise ValueError("packet does not split back into the requested operations")
            _check_bundle(decoded, pc)
        return packed
    except (SyntaxError, AssertionError, KeyError, IndexError, TypeError, ValueError, OverflowError) as exc:
        raise cevax.EncodeError(f"{text!r} at {pc:#x}: {exc}") from exc


def assemble(source, base=0):
    if base < 0 or base % 16 or base > 0xffffffff:
        raise ValueError("PMEM base must be an aligned 32-bit byte address")
    p = cevax.assemble(source, base=base, encoder=encode_packet)
    if not p.size or p.size + base > 2**32:
        raise ValueError("empty or wrapping program")
    if p.loop_problems:
        raise ValueError(" / ".join(p.loop_problems))
    return asm.unswizzle_128(struct.pack(f"<{p.size // 2}H", *cevax.image(p)))


def image(words, cells=False):
    if cells:
        return struct.pack(f"<{len(words)}H", *words)
    if len(words) % 8:
        raise ValueError("PMEM must contain whole fetch lines")
    return asm.swizzle_128(words)


def load(path, base=0, cells=False):
    path = Path(path)
    if path.suffix.lower() in (".s", ".asm"):
        if cells:
            raise ValueError("--cells is for binary input")
        return assemble(path.read_text(encoding="utf-8-sig"), base)
    raw = path.read_bytes()
    if base < 0 or not raw or (base | len(raw)) % (2 if cells else 16) or base + len(raw) > 2**32:
        raise ValueError("empty, misaligned or wrapping code. Use --cells for logical halfwords")
    return list(struct.unpack(f"<{len(raw)//2}H", raw)) if cells else asm.unswizzle_128(raw)


def secondary(op, pc):
    try:
        text, n = cevax.decode(op, pc=pc)
        if n == len(op) and not text.startswith(".") and cevax.encode(text, pc) == op:
            return text
    except (ValueError, KeyError, IndexError):
        pass
    return None


def listing(words, base=0):
    return list(trace.iter_packets(words, base, secondary))


def _check_bundle(ops, pc):
    # A sibling mode write currently changes the value seen by another
    # slot depending on issue order. Keep control and modes standalone.
    units = set()
    for op in ops:
        name = trace.describe(op, pc, secondary).split()[0].split("{")[0].lower()
        unit = name.split(".")[0]
        if unit not in ("ls0", "ls1", "vb", "va", "m0", "m1", "sc", "s") or name in (
            "vb.vlbf", "vb.vmova", "sc.lbf", "sc.in", "sc.out", "s.mov", "sc.mov"
        ):
            raise ValueError(f"unsupported parallel operation {name} at {pc:#x}")
        if unit in units:
            raise ValueError(f"duplicate {unit} slot at {pc:#x}")
        units.add(unit)


def _number(value, bits):
    if isinstance(value, str):
        value = int(value, 0)
    if type(value) is not int or not -(1 << (bits - 1)) <= value < (1 << bits):
        raise ValueError(f"expected a signed or unsigned {bits}-bit value")
    return value & ((1 << bits) - 1)


def _register(cpu, name):
    match = re.fullmatch(r"(v|r|a|vc|g)([0-9]+)", name)
    if not match:
        raise ValueError(f"unknown register {name!r}")
    kind, idx = match.group(1), int(match.group(2))
    if idx >= {"r": 8, "g": 8, "a": 16, "vc": 4, "v": 16}[kind]:
        raise ValueError(f"invalid register {name}")
    return {"r": cpu.sc, "g": cpu.sc, "v": cpu.vreg, "vc": cpu.vc, "a": cpu.a}[kind], idx + (8 if kind == "g" else 0)


def _value(name, value):
    if name.startswith("v") and not name.startswith("vc"):
        if not isinstance(value, list) or len(value) != 16:
            raise ValueError(f"{name} needs exactly sixteen 32-bit words")
        return [_number(x, 32) for x in value]
    return _number(value, 32)


class Runner(sim.CevaSim):
    def __init__(self, words, base, collect):
        super().__init__(words, base_addr=base, strict_timing=True)
        self.dynamic = [] if collect else None
        self._cache = {}

    def _exec_packet(self, i, pc):
        if pc not in self._cache:
            _, ops = trace.packet_slots(self, i)
            if len(ops) > 1:
                _check_bundle(ops, pc)
            self._cache[pc] = trace.decode_packet(self, i, pc, secondary)
        if self.dynamic is not None:
            self.dynamic.append(self._cache[pc])
        return super()._exec_packet(i, pc)

    def _exec_one(self, i, pc):
        # These upstream model paths either omit effects or consume the
        # wrong number of cells. Never report a successful run through them.
        w = self.words[i]
        extended = w & 0xff00 == 0xf800
        offset = i+2 if extended else i
        op = self.words[offset] & 0xbfff
        arg = self.words[offset+1] if offset+1 < len(self.words) else 0
        relative = op & 0xff80 == 0x9a80
        absolute = op & 0xff00 == 0x9b00
        sub = (op >> 5) & 3
        if (w in (0x5c90, 0x5c10) or (op == 0x9e80 and arg & 0x4000)
                or (relative and (sub not in (1, 3) if extended else sub == 3))
                or (absolute and (not extended or sub == 2))
                or ((relative or absolute) and arg & 0x60) or
                (w in (0xcdc6, 0xc9d6) and i+2 < len(self.words) and
                 self.words[i+2] & 0xffc0 == 0x3800)):
            raise sim.SimError(f"unmodeled instruction {w:04X} at PC {pc:#x}")
        return super()._exec_one(i, pc)


def run(words, fixture=None, *, base=0, limit=100000, collect=False):
    """Simulate with a JSON-compatible initial state and optional assertions."""
    if fixture is None:
        fixture = {}
    if not isinstance(fixture, dict) or set(fixture) - {"registers", "memory", "read", "expect"}:
        raise ValueError("fixture fields are registers, memory, read and expect")
    if type(limit) is not int or limit <= 0:
        raise ValueError("expected a positive packet bound")
    cpu = Runner(words, base, collect)
    for field in fixture:
        if not isinstance(fixture[field], dict):
            raise ValueError(f"expected an object for {field}")
    for name, value in fixture.get("registers", {}).items():
        bank, index = _register(cpu, name)
        bank[index] = _value(name, value)
    for address, data in fixture.get("memory", {}).items():
        start = _number(address, 32)
        raw = bytes.fromhex(data)
        if len(raw) + start > 2**32:
            raise ValueError("wrapping memory range")
        cpu.load_bytes(start, raw)
    cpu.run(max_packets=limit)
    if cpu.pkt > limit:
        raise ValueError("loop tail exceeded packet budget")
    regs = {name: bank[idx] for prefix, n in (("v", 16), ("r", 8), ("g", 8), ("a", 16), ("vc", 4))
            for name in [prefix + str(i) for i in range(n)] for bank, idx in [_register(cpu, name)]}
    mem = {}
    for address, n in fixture.get("read", {}).items():
        start = _number(address, 32)
        if type(n) is not int or not 0 <= n <= 1048576 or start + n > 2**32:
            raise ValueError("read length must fit a non-wrapping 1 MiB window")
        mem[address] = cpu.dump_bytes(start, n).hex()
    expected = fixture.get("expect", {})
    for name, value in expected.items():
        if name in mem:
            want, actual = bytes.fromhex(value).hex(), mem[name]
        elif name in regs:
            want, actual = _value(name, value), regs[name]
        else:
            raise ValueError(f"unknown assertion {name!r}, declare memory windows in read")
        if want != actual:
            raise ValueError(f"{name} mismatch: expected {want}, observed {actual}")
    result = dict(packets=cpu.pkt, halted=cpu.halted, registers=regs, memory=mem,
                  checked=list(expected))
    if collect:
        result["trace"] = cpu.dynamic
    return result
