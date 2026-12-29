# SPDX-License-Identifier: AGPL-3.0-or-later
"""Command line for the offline toolkit."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

from . import __version__, program
from .backend import VENDOR, sim


def _read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def _save(path, text):
    path.write_text(text, encoding="utf-8")


def _pretty(obj):
    print(json.dumps(obj, indent=2))


def _integer(text):
    return int(text, 0)


def parser():
    p = argparse.ArgumentParser(prog="ceva", description="Offline Sparrow2 CEVA-XC development tools")
    p.add_argument("--version", action="version", version=f"CEVA Toolkit {__version__} · toolya — https://toolya.dev")
    sub = p.add_subparsers(dest="cmd", required=True)
    from .hardware import add_commands
    add_commands(sub)
    doc = sub.add_parser("docs", help="search instruction evidence or generate the reference")
    doc.add_argument("query", nargs="?", default="")
    doc.add_argument("--html", type=Path, help="write complete searchable reference")
    doc.add_argument("--json", action="store_true")
    bench = sub.add_parser("benchmark", help="check both synthetic CEVA24 jobs")
    bench.add_argument("--json", action="store_true")
    bench.add_argument("--trace", type=Path, help="save the full simulated 20 MHz trace")
    bench.add_argument("--html", type=Path, help="profile the 20 MHz trace")
    for name, help_text in (
        ("asm", "assemble text into a PMEM image"),
        ("disasm", "list packets and normalized slots"),
        ("simulate", "execute an offline kernel with strict timing checks"),
        ("verify", "check fixture expectations on one or more implementations"),
        ("profile", "analyze dependencies and unit pressure"),
    ):
        s = sub.add_parser(name, help=help_text)
        s.add_argument("program", type=Path, nargs="+" if name == "verify" else None,
                       help="source (.s or .asm) or PMEM image" + (" or .json trace" if name == "profile" else ""))
        s.add_argument("--base", type=_integer, default=0, help="logical byte address, e.g. 0x1000")
        s.add_argument("--cells", action="store_true", help="binary in execution order instead of PMEM fetch order")
        if name == "asm":
            s.add_argument("-o", "--output", type=Path, required=True)
        elif name == "disasm":
            how = s.add_mutually_exclusive_group()
            how.add_argument("--source", action="store_true", help="lossless .cells lines with decoded comments")
            how.add_argument("--json", action="store_true")
        else:
            s.add_argument("--input", type=Path, required=name == "verify", help="JSON fixture")
            s.add_argument("--limit", type=int, default=100000, help="maximum dynamic packets")
            if name == "profile":
                s.add_argument("--static", action="store_true", help="linear order including padding, no execution")
                s.add_argument("--html", type=Path)
                s.add_argument("--json", type=Path, help="save detailed analysis")
            if name == "simulate":
                s.add_argument("--trace", type=Path, help="save trace for profile")
    return p


def _profile(packets, html=None, detail=None):
    from .profiler import analyze, render
    report = analyze(packets)
    if html:
        _save(html, render(report))
    if detail:
        _save(detail, json.dumps(report) + "\n")
    return {k: report[k] for k in ("summary", "units")}


def benchmark(args):
    import tempfile
    command = [sys.executable, "-B", str(VENDOR / "ceva24" / "benchmark.py"), "--json"]
    with tempfile.TemporaryDirectory() as tmp:
        path = args.trace or Path(tmp) / "trace.json"
        if args.trace or args.html:
            command.extend(["--trace", str(path)])
        check = subprocess.run(command, env={**os.environ, "OPENOFDM": str(VENDOR / "openofdm")},
                               stdout=subprocess.PIPE, encoding="utf-8")
        if check.returncode:
            raise ValueError("benchmark verification failed")
        data = json.loads(check.stdout)
        if args.html:
            data["wide_profile"] = _profile(_read(path), args.html)
        if args.json:
            _pretty(data)
        else:
            for r in data["results"]:
                print(f"{r['mhz']:2} MHz   {r['packets']:,} packets   {r['pmem_bytes']:,} PMEM bytes   verified")


def execute(a):
    if a.cmd == "hardware":
        from .hardware import execute as hardware_command
        return hardware_command(a)
    paths = [getattr(a, key, None) for key in ("program", "input", "output", "html", "json", "trace")]
    paths = [p.resolve() for p in paths if isinstance(p, Path)]
    if len(set(paths)) != len(paths):
        raise ValueError("choose distinct paths for inputs and outputs")
    if a.cmd == "docs":
        from . import catalog
        if a.html:
            _save(a.html, catalog.render_html())
        if a.json:
            _pretty(catalog.search(a.query))
        elif a.query or not a.html:
            print(catalog.describe(a.query))
        return
    if a.cmd == "benchmark":
        return benchmark(a)
    if a.cmd == "asm":
        words = program.assemble(a.program.read_text(encoding="utf-8-sig"), a.base)
        a.output.write_bytes(program.image(words, a.cells))
        return
    if a.cmd == "profile" and a.program.suffix.lower() == ".json":
        if a.static or a.input or a.cells or a.base:
            raise ValueError("a saved trace already specifies its instructions and addresses")
        _pretty(_profile(_read(a.program), a.html, a.json))
        return
    if a.cmd == "verify":
        fixture = _read(a.input)
        if not isinstance(fixture, dict) or not fixture.get("expect"):
            raise ValueError("verify requires a nonempty expect object")
        for path in a.program:
            result = program.run(program.load(path, a.base, a.cells), fixture, base=a.base, limit=a.limit)
            print(f"{path}   {len(result['checked'])} assertions passed   {result['packets']} packets")
        return
    words = program.load(a.program, a.base, a.cells)
    if a.cmd == "disasm":
        rows = program.listing(words, a.base)
        if a.json:
            return _pretty(rows)
        if a.source and len(words) % 8:
            raise ValueError("lossless source requires whole 16-byte lines")
        for row in rows:
            cells = " ".join(f"{w:04X}" for w in row["cells"])
            decoded = " || ".join(row["slots"])
            if a.source:
                # A packed image may have crossed a fetch boundary. Emit
                # line fragments so the assembler never inserts extra NOPs.
                pc, fragment = row["pc"] - a.base, row["cells"]
                while fragment:
                    take = 8 - ((pc // 2) % 8)
                    part = fragment[:take]
                    print(".cells", " ".join(f"{w:04X}" for w in part), " //", decoded)
                    decoded = "continued packet"
                    pc += 2 * len(part)
                    fragment = fragment[take:]
            else:
                print(f"{row['pc']:08X}  {cells:30}  {decoded}")
        return
    if a.cmd == "profile" and a.static:
        if a.input:
            raise ValueError("--static never executes a fixture")
        _pretty(_profile(program.listing(words, a.base), a.html, a.json))
        return
    run = program.run(words, _read(a.input) if a.input else None, base=a.base,
                      limit=a.limit, collect=a.cmd == "profile" or bool(a.trace))
    trace = run.pop("trace", None)
    if a.cmd == "profile":
        _pretty(_profile(trace, a.html, a.json))
    else:
        if a.trace:
            _save(a.trace, json.dumps(trace) + "\n")
        _pretty(run)


def main(argv=None):
    if not __debug__:
        print("ceva requires Python assertions enabled", file=sys.stderr)
        return 2
    a = parser().parse_args(argv)
    try:
        return execute(a) or 0
    except (OSError, ValueError, KeyError, IndexError, TypeError, OverflowError, sim.SimError, AssertionError) as exc:
        print(f"ceva: {exc}", file=sys.stderr)
        return 1
