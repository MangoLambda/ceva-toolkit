# SPDX-License-Identifier: AGPL-3.0-or-later
"""CEVA conformance commands. Offline by default, with explicit hardware boundaries."""
import json
from pathlib import Path
import sqlite3

from . import bench_server, evidence, evidence_view, monitor, ram


def add_commands(sub):
    h = sub.add_parser("hardware", help="fixed RAM conformance jobs and host-side evidence")
    cmds = h.add_subparsers(dest="action", required=True)
    cmds.add_parser("check", help="read-only ADB identity check, no DSP activity")
    plan = cmds.add_parser("plan", help="list the fixed test inventory without connecting")
    plan.add_argument("--json", action="store_true", help="print the complete manifest")
    copies = cmds.add_parser("isa1", help="write separate fixed arithmetic source variants for ISA1")
    copies.add_argument("--out", type=Path, required=True, help="new output directory only")
    for name, help_text in (
        ("init", "initialize a local SQLite database with the cited public results"),
        ("simulate", "exercise all wrapped kernels offline and save the results"),
        ("rehearse", "test the loopback monitor with an offline fixture, recorded as mock"),
        ("import-isa1", "validate isolated reports from the seven ISA1 variants"),
        ("report", "recompute comparisons and export a local report"),
        ("run", "attended test via an independently reviewed RAM-only monitor"),
        ("monitor", "serve one attended session on an isolated, preconfigured serial fixture"),
    ):
        cmd = cmds.add_parser(name, help=help_text)
        if name != "monitor":
            cmd.add_argument("--db", type=Path, required=True, help="host evidence database (.sqlite or .db)")
        if name in ("report", "simulate", "run", "import-isa1", "rehearse"):
            cmd.add_argument("--html", type=Path)
            cmd.add_argument("--json", type=Path)
        if name == "import-isa1":
            cmd.add_argument("logs", nargs="+", type=Path)
        if name == "run":
            cmd.add_argument("--monitor-port", type=int, required=True, help="reviewed loopback monitor only")
            cmd.add_argument("--session", help="one-use session printed by hardware monitor")
        if name == "monitor":
            cmd.add_argument("--monitor-port", type=int, default=0, help="loopback port, default auto-assign")
            cmd.add_argument("--serial-port", required=True, help="dedicated lab fixture port")
        if name in ("run", "monitor"):
            cmd.add_argument("--monitor-sha256", required=True, help="expected reviewed monitor build digest")
            cmd.add_argument("--attended-ram-only", required=True, action="store_true",
                             help="confirm attended session and reviewed volatile-only provider")


def summary(data):
    runs = data["sessions"]
    origins = {}
    for origin in ("simulator", "mock", "hardware", "reported"):
        group = [s["observations"] for s in runs if s["origin"] == origin]
        origins[origin] = dict(sessions=len(group), cases=sum(map(len, group)),
                               mismatched_cases=sum(not o["match"] for g in group for o in g))
    return dict(suite=data["suite"], cases=len(data["cases"]), published_blocks=len(data["published"]),
                origins=origins, attempts=data["attempts"], recovery_pending=data["recovery_pending"])


def _paths(args):
    if args.db.suffix.lower() not in (".db", ".sqlite"):
        raise ValueError("use a .sqlite or .db path on the host")
    for ext in ("html", "json"):
        path = getattr(args, ext, None)
        if path and any(p.resolve() == path.resolve() or
                        (p.exists() and path.exists() and p.samefile(path)) for p in getattr(args, "logs", ())):
            raise ValueError("refusing to overwrite a report input")
        if path is not None and (path.suffix.lower() != "." + ext or path.is_symlink() or
                                 path.resolve() == args.db.resolve() or
                                 (path.exists() and args.db.exists() and path.samefile(args.db))):
            raise ValueError(f"use a separate .{ext} file for the {ext} report")


def execute(args):
    if args.action == "monitor":
        return bench_server.physical(args.serial_port, args.monitor_port, args.monitor_sha256)
    if args.action == "isa1":
        from .isa1 import write_copies
        print(json.dumps(write_copies(args.out), indent=2))
        return 0
    if args.action == "check":
        result = monitor.inspect_n3()
        del result["transport_id"]
        print(json.dumps(dict(result, dsp_access="untested", bench_fixture="separately required"), indent=2))
        return 0
    if args.action == "plan":
        plan = ram.manifest()
        if args.json:
            print(json.dumps(plan, indent=2))
        else:
            print(f"{plan['abi']}  {plan['profile']}  {len(plan['cases'])} cases\n{plan['suite']}")
            for c in plan["cases"]:
                print(f"{c['id']:26} {c['instruction']:16} {c['kind']:12} {c['pmem_bytes']:3} bytes")
        return 0
    _paths(args)
    run = None
    try:
        with evidence.database(args.db, create=args.action in ("simulate", "init", "import-isa1", "rehearse")) as db:
            if args.action == "run":
                evidence.report(db)  # reject corrupt history before acquiring hardware
                run = monitor.measure(db, args.monitor_port, args.monitor_sha256, session=args.session)
            elif args.action == "rehearse":
                run = bench_server.rehearse(db)
            elif args.action == "simulate":
                run = monitor.simulate(db)
            elif args.action == "import-isa1":
                run = evidence.import_isa1(db, (p.read_text(encoding="utf-8-sig") for p in args.logs))
            data = evidence.report(db)
    except sqlite3.Error as exc:
        raise ValueError(f"evidence database: {exc}") from exc
    if getattr(args, "html", None):
        args.html.write_text(evidence_view.render(data), encoding="utf-8", newline="\n")
    if getattr(args, "json", None):
        args.json.write_text(json.dumps(data, indent=2)+"\n", encoding="utf-8", newline="\n")
    result = summary(data)
    if run is not None:
        result["last_run"] = run
    print(json.dumps(result, indent=2))
    if result["recovery_pending"]:
        return 4
    return 3 if run and run["mismatches"] else 0
