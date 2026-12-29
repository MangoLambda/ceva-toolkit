# SPDX-License-Identifier: AGPL-3.0-or-later
"""Reproduce the CEVA24 synthetic filtered FM job in strict CevaSim."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import struct

if not __debug__:
    raise RuntimeError("Run Python with assertions enabled to check the assembly.")

from channel import FILTERED, HISTORY, constants
from fused import BLOCK, N, RING, RING_END, WIDE_PARTS
from local_worker import BOX, DESCRIPTOR, DONE, RUN, STREAM_ID, program
from native import N3_SIM, N3_WIDE, STREAM_OUTPUT, ca, cs
import reference as ref


# Packet count, program size and complete synthetic output fingerprint from
# the original CEVA24 comparison. Sequence and generation affect the digest.
BASELINES = {
    10: (18186, 5696, "603d39a60d659b18b7271ead225d51f2e0b55b477975dd143c52d8b36ff08230"),
    20: (20491, 6144, "af1426c5a80f7e535f27cf50d9529cd02a7903b64dcf6a86741b22164040c0fe"),
}
SEQ, GENERATION, POLLS = 0xfedcba98, 0x81234567, 4
WEIGHTS, BIAS, GAIN = (17, -19, 23, -29, -31, 37, 41, 43), (-127, 211), 2

# Attribute issue to the emitted address range, including setup and drain
# instructions. Repeated labels for the Control region are intentional.
REGIONS = (
    ("edges", "IQ edges and phase anchor"),
    ("discriminator", "FM differences and packing"),
    ("angles", "Phase"),
    ("fir_plane", "Channel FIR"),
    ("tip_done", "Planar conversion, tags and FIR setup"),
    ("sync_tip", "Sync detector"),
    ("fused", "Four-antenna combiner"),
    ("dma_begin", "DMA routines"),
    ("sent", "Control"),
    ("products", "Feedback products and output setup"),
    ("idle", "Control"),
)


def fixture(wide):
    """Repeat a deterministic 7,680-byte IQ8 window two or four times."""
    seed = bytes((i * 17 + i // 256 * 29 + 3) & 255 for i in range(4 * N))
    return seed * (4 if wide else 2)


def vectors():
    """Compact FE27 weights and clamp constants. One word per broadcast."""
    w = [WEIGHTS[k] * 128 for k in (0, 2, 1, 3, 4, 6, 5, 7)]
    rnd = 128 >> GAIN
    return struct.pack(
        "<8h2I2h5I16x", *w, 0x0000ffff, 0xff00ff00, BIAS[0] + rnd, BIAS[1] + rnd,
        0xff80ff80, 0xff7fff7f, 0x007f007f, 0x00ff00ff, 0x0000ffff,
    )


class Registers(dict):
    """Defer each raw IQ copy until its fifth status read."""

    def __init__(self, worker):
        super().__init__()
        self.worker = worker

    def __setitem__(self, reg, value):
        if self.worker.pending and reg in (0x1c, 0x20, 0x24):
            raise AssertionError("Changed an active transfer descriptor")
        super().__setitem__(reg, value)

    def get(self, reg, default=None):
        sim = self.worker
        if reg == 0x24 and sim.pending:
            sim.polls += 1
            if sim.polls <= POLLS:
                return 1 << 29
            ctl, sim.pending = sim.pending, None
            cs.CevaSim._ddma(sim, ctl)
            sim.readable += ctl & 0xfffff
            sim.transfers += 1
        return super().get(reg, default)


class Worker(cs.CevaSim):
    def __init__(self, wide, trace=None):
        self.active = False
        self.layout = N3_WIDE if wide else N3_SIM
        self.span = BLOCK * (2 if wide else 1)
        self.trace = trace
        self.packets = Counter()
        self.operations = defaultdict(Counter)
        words, labels = program(wide=wide)
        super().__init__(words, base_addr=self.layout.origin, strict_timing=True)
        self.labels = labels
        self.readable = self.transfers = 0
        self.pending = None
        self.cpm = Registers(self)
        self.ddma_emulate = True
        params = bytes([128])*64 + bytes([127])*64 if wide else DESCRIPTOR.ljust(64, b"\0")
        self.load_bytes(self.layout.control + 64, params)
        self.load_bytes(self.layout.control + 1152, constants())
        self.run(start_addr=self.layout.entry, stop_at={labels["listen"]}, max_packets=256)

    def _ddma(self, ctl):
        if RING <= self.cpm[0x1c] < RING_END:
            assert self.cpm[0x1c] == RING + self.readable
            assert self.cpm[0x20] == self.layout.raw + self.readable
            assert self.readable + (ctl & 0xfffff) <= self.span
            self.pending = ctl
            self.polls = 0
        else:
            super()._ddma(ctl)

    def read_u8(self, addr):
        if self.layout.raw + self.readable <= addr < self.layout.raw + self.span:
            raise AssertionError(f"IQ read before simulated DMA completion at {addr:#x}")
        return super().read_u8(addr)

    def _exec_packet(self, i, pc):
        if self.active:
            self.region = next(name for label, name in REGIONS if pc >= self.labels[label])
            self.packets[self.region] += 1
            if self.trace is not None:
                self.trace.append({"pc": pc, "slots": []})
        return super()._exec_packet(i, pc)

    def _exec_one(self, i, pc):
        if self.active:
            slot = ca.decode_one(self.words, i, pc)[0].strip().removeprefix("|| ").strip()
            op = slot.split()[0].split("{")[0]
            self.operations[self.region][op] += 1
            if self.trace is not None:
                self.trace[-1]["slots"].append(slot)
        return super()._exec_one(i, pc)

    def submit(self, raw):
        assert len(raw) == self.span
        self.load_bytes(BOX, struct.pack("<Ii6I", RUN, GAIN-8, 0, SEQ, GENERATION, 0, 0, FILTERED))
        self.load_bytes(BOX + 128, vectors())
        self.load_bytes(RING, raw)
        start = self.pkt
        self.active = True
        self.run(start_addr=self.labels["listen"], stop_at={self.labels["idle"]},
                 max_packets=start + 150_000)
        assert not self.halted
        self.run(start_addr=self.labels["idle"], stop_at={self.labels["listen"]},
                 max_packets=self.pkt + 32)
        self.active = False
        assert not (self.halted or self.pending or self.hazards)
        assert self.readable == self.span
        assert self.pkt - start == sum(self.packets.values())
        return self.pkt - start


def verify_bytes(label, actual, expected):
    if len(actual) != len(expected):
        raise AssertionError(f"{label} length {len(actual)} differs from {len(expected)}")
    if actual != expected:
        i = next(i for i, (a, b) in enumerate(zip(actual, expected)) if a != b)
        raise AssertionError(f"{label} byte {i}: got {actual[i]}, expected {expected[i]}")


def check_output(sim, raw):
    iq = ref.reference(raw, WEIGHTS, BIAS, GAIN)
    verify_bytes("IQ", sim.dump_bytes(sim.layout.output, 2*N), iq)
    wire, history = ref.fm(iq, GAIN)
    verify_bytes("FIR history", sim.dump_bytes(sim.layout.control + HISTORY, 128),
                 struct.pack("<64h", *history[0], *history[1]))
    expected = (bytes(wire) + ref.product_reference(raw)
                + ref.job_words(ref.packed_sync(iq), SEQ, GENERATION))
    actual = sim.dump_bytes(STREAM_OUTPUT, len(expected))
    verify_bytes("FM, edges, products and sync", actual, expected)
    reply = struct.unpack("<8I", sim.dump_bytes(BOX, 32))
    assert reply[0] == 0 and reply[2:6] == (STREAM_ID, SEQ, SEQ, DONE)
    return sha256(actual).hexdigest()


def counts(ops):
    # Preserve explicit issue-unit prefixes. Ambiguous mnemonics are
    # reported separately rather than guessing a physical execution unit.
    units = Counter()
    for op, n in ops.items():
        prefix = op.partition(".")[0]
        units[prefix if prefix.isupper() or op == "nop" else "other"] += n
    return {"slots": sum(ops.values()), "nops": ops["nop"], "units": dict(units)}


def run(mhz, trace=None):
    if mhz not in BASELINES:
        raise ValueError("Supported benchmark widths are 10 and 20 MHz")
    wide = mhz == 20
    raw = fixture(wide)
    sim = Worker(wide, trace)
    packets = sim.submit(raw)
    size = 2 * len(sim.words)
    digest = check_output(sim, raw)
    observed = (packets, size, digest)
    assert observed == BASELINES[mhz], (observed, BASELINES[mhz])
    assert sim.transfers == (WIDE_PARTS if wide else 1)
    regions = []
    for name, n in sim.packets.most_common():
        ops = sim.operations[name]
        regions.append({"name": name, "packets": n, **counts(ops), "operations": dict(ops)})
    return {
        "mhz": mhz, "packets": packets, "pmem_bytes": size, "verified": True,
        "output_sha256": digest, "raw_transfers": sim.transfers,
        **counts(sum(sim.operations.values(), Counter())), "regions": regions,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version="CEVA24 · toolya — https://toolya.dev")
    parser.add_argument("--json", action="store_true", help="Print the full report as JSON")
    parser.add_argument("--trace", type=Path, help="Write 20 MHz issued packets to a JSON file")
    args = parser.parse_args()
    trace = [] if args.trace else None
    results = [run(10), run(20, trace)]
    if args.trace:
        assert len(trace) == results[1]["packets"] and all(row["slots"] for row in trace)
        args.trace.write_text(json.dumps(trace, separators=(",", ":")) + "\n", encoding="utf-8")
    if args.json:
        print(json.dumps({"benchmark": "CEVA24", "samples": N, "busy_polls": POLLS, "results": results}))
    else:
        for row in results:
            print(f"{row['mhz']:2} MHz  {row['packets']:,} packets  {row['pmem_bytes']:,} PMEM bytes"
                  f"  {row['nops']:,} NOPs  verified")


if __name__ == "__main__":
    main()
