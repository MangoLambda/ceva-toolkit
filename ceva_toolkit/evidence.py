# SPDX-License-Identifier: AGPL-3.0-or-later
"""Host-side conformance ledger. Only complete observations become comparable."""
from contextlib import contextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sqlite3
import struct

from . import published, ram
from .ram import canonical, digest, manifest

APP = 0x43455641
VERSION = 1


def _check(ok, msg):
    if not ok:
        raise ValueError(msg)


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _seed(connection):
    plan = manifest()
    suite = plan["suite"]
    with connection:
        connection.execute("INSERT OR IGNORE INTO suites VALUES(?,?,?,?)",
                           (suite, plan["abi"], plan["profile"], canonical(plan)))
        for case in plan["cases"]:
            connection.execute("INSERT OR IGNORE INTO cases VALUES(?,?,?,?,?,?)",
                               (suite, case["id"], case["instruction"], case["kind"],
                                case["program_sha256"], canonical(case["expected"])))
        for row in published.rows():
            connection.execute("INSERT OR IGNORE INTO published_reports VALUES(?,?,?,?,?,?)",
                               (row["id"], row["instruction"], row["source"],
                                canonical(row["inputs"]), canonical(row["outputs"]), row["notes"]))


@contextmanager
def database(path, *, create=False):
    """Use native SQLite on the host only. Reject unrelated database files."""
    memory = str(path) == ":memory:"
    if not memory:
        path = Path(path)
        if not path.exists() and not create:
            raise ValueError("no evidence database. Use hardware init or simulate first")
        if path.exists() and path.stat().st_size == 0:
            raise ValueError("refusing an existing empty file")
    target = ":memory:" if memory else path.resolve().as_uri() + ("?mode=rwc" if create else "?mode=rw")
    db = sqlite3.connect(target, uri=True, timeout=5)
    try:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        app = db.execute("PRAGMA application_id").fetchone()[0]
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if (app, version) == (0, 0) and (memory or create):
            _check(not db.execute("SELECT 1 FROM sqlite_master").fetchone(), "unrelated database")
            sql = Path(__file__).with_name("evidence.sql").read_text(encoding="utf-8")
            db.executescript(f"BEGIN IMMEDIATE;\n{sql}\nPRAGMA application_id={APP};"
                             f" PRAGMA user_version={VERSION}; COMMIT;")
        else:
            _check((app, version) == (APP, VERSION), "unexpected evidence database or version")
        if create or memory:
            _seed(db)
        verify_index(db)
        yield db
    finally:
        db.close()


def verify_index(db):
    plan = manifest()
    suite = plan["suite"]
    spec = db.execute("SELECT manifest,abi,profile FROM suites WHERE suite=?", (suite,)).fetchone()
    _check(spec == (canonical(plan), plan["abi"], plan["profile"]), "manifest changed or missing")
    cases = set(db.execute("SELECT id,instruction,kind,program_sha256,expected FROM cases WHERE suite=?", (suite,)))
    wanted = {(c["id"], c["instruction"], c["kind"], c["program_sha256"], canonical(c["expected"]))
              for c in plan["cases"]}
    _check(cases == wanted, "case inventory changed")
    reports = set(db.execute("SELECT * FROM published_reports"))
    _check(reports == {(r["id"], r["instruction"], r["source"], canonical(r["inputs"]),
                       canonical(r["outputs"]), r["notes"]) for r in published.rows()},
           "published evidence differs from the cited source snapshot")


def _recovery_pending(db):
    # Every hardware attempt in this ledger shares the same physical bench,
    # including attempts from older suite revisions and other providers.
    return db.execute("SELECT 1 FROM attempts WHERE origin='hardware'"
                      " AND state IN ('in_progress','uncertain') LIMIT 1").fetchone() is not None


def reserve(db, run_id, origin, provider):
    _check(re.fullmatch("[0-9a-f]{32}", run_id) and run_id != "0"*32, "invalid session id")
    _check(re.fullmatch("[0-9a-f]{64}", provider), "expected provider SHA-256")
    _check(not db.in_transaction, "reservation requires a separate transaction")
    suite = manifest()["suite"]
    with db:
        # Serialize the final check with insertion even in older ledgers
        # without the partial index. Release the DB lock before any I/O
        # with a monitor. The committed row persists across disconnects.
        db.execute("BEGIN IMMEDIATE")
        if origin == "hardware":
            _check(not _recovery_pending(db), "previous hardware recovery unverified")
        db.execute("INSERT INTO attempts VALUES(?,?,?,?,?,?)",
                   (run_id, suite, now(), origin, provider, "in_progress"))


def abort(db, run_id, *, recovered):
    with db:
        db.execute("UPDATE attempts SET state=? WHERE id=? AND state='in_progress'",
                   ("invalid" if recovered else "uncertain", run_id))


def _compare(plan, measurements, origin):
    _check(isinstance(measurements, dict) and measurements, "missing measurements")
    cases = plan["cases"][:len(measurements)]
    _check(set(measurements) == {case["id"] for case in cases}, "missing or extra cases")
    for case in cases:
        ident = case["id"]
        observed = measurements[ident]
        expect = case["expected"]
        _check(isinstance(observed, dict) and observed.keys() == expect.keys(), "incomplete registers")
        differences = {}
        for reg, vector in observed.items():
            _check(isinstance(vector, list) and len(vector) == 16 and
                   all(type(v) is int and 0 <= v < 2**32 for v in vector), "malformed vector")
            bad = [i for i, value in enumerate(vector) if value != expect[reg][i]]
            if bad:
                differences[reg] = bad
        if origin == "hardware":
            _check(not differences or case is cases[-1], "continued after a hardware mismatch")
            _check(case is not cases[-1] or differences or len(cases) == len(plan["cases"]),
                   "hardware session ended early")
        else:
            _check(len(cases) == len(plan["cases"]), "incomplete suite")
        yield ident, observed, sum(map(len, differences.values())), differences


def _record_hash(run_id, origin, provider, started, ended, plan, rows, receipts):
    """Reconstruct the expected guarded readbacks, including each session-specific echo."""
    checks = [dict(op=op, **ram.ACK[op]) for op in ("inspect", "acquire")]
    for seq, (ident, observed, _, _) in enumerate(rows):
        task = ram.job(ident, run_id)
        out = b"".join(struct.pack("<16I", *observed[r]) for r in task.registers)
        buf = ram.GUARD + out + task.inputs[-2*ram.ROW:]
        ram.extract(task, task.inputs, buf)
        checks.append(dict(op="case", case=ident, sequence=seq, **ram.ACK["case"],
                           program_sha256=plan["cases"][seq]["program_sha256"],
                           scratch_sha256=ram.sha256(task.inputs + buf).hexdigest()))
    checks.extend(dict(op=op, **ram.ACK[op]) for op in ("stop", "release", "verify"))
    _check(canonical(receipts) == canonical(checks), "missing or inconsistent completion receipts")
    return digest([run_id, origin, provider, started, ended, plan["suite"], rows, checks])


def import_isa1(db, texts):
    """Parse and atomically record one or more isolated ISA1 reports."""
    from .isa1_results import parse
    plan = manifest()
    ids = []
    with db:
        for text in texts:
            entry = parse(text)
            key = digest(["isa1", entry["generation"]])
            if db.execute("SELECT 1 FROM isa1_batches WHERE generation_digest=?", (key,)).fetchone():
                raise ValueError("repeated ISA1 generation")
            values = [key, plan["suite"], entry["batch"], canonical(entry["measurements"])]
            db.execute("INSERT INTO isa1_batches VALUES(?,?,?,?,?)", (*values, digest(values)))
            ids.append("report-" + key)
        imported = [s for s in _imports(db, plan) if s["id"] in ids]
        checked = [obs for s in imported for obs in s["observations"]]
        return dict(origin="reported", batches=len(imported), cases=len(checked),
                    mismatches=sum(not o["match"] for o in checked))


def _imports(db, plan):
    from .isa1 import batches
    variants = {b["id"]: b for b in batches()}
    for key, suite, name, raw, checksum in db.execute(
            "SELECT * FROM isa1_batches WHERE suite=? ORDER BY batch,generation_digest", (plan["suite"],)):
        _check(digest([key, suite, name, raw]) == checksum, "changed ISA1 record")
        batch = variants[name]
        selected = [r for r in plan["cases"] if r["id"] in batch["cases"]]
        observations = [dict(id=k, actual=v, match=n == 0, differences=d)
                        for k, v, n, d in _compare({"cases": selected}, json.loads(raw), "reported")]
        yield dict(id="report-" + key, origin="reported", suite=suite,
                   profile=plan["profile"]+" / "+name, batch=name, observations=observations)


def commit(db, run_id, measurements, receipts):
    """Internal protocol completion. Never trust submitted pass/fail flags."""
    plan = manifest()
    with db:
        info = db.execute("SELECT origin,provider_digest,started_utc FROM attempts WHERE id=? AND suite=?"
                          " AND state='in_progress'", (run_id, plan["suite"])).fetchone()
        _check(info is not None, "missing, completed or stale session")
        rows = list(_compare(plan, measurements, info[0]))
        ended = now()
        checksum = _record_hash(run_id, *info, ended, plan, rows, receipts)
        # Validation can take place while another connection records an
        # abort. Claim the same still-active attempt in a single write.
        # Roll back the transition as well if either insert fails.
        if not db.in_transaction:
            db.execute("BEGIN IMMEDIATE")
        changed = db.execute("UPDATE attempts SET state='complete' WHERE id=? AND suite=?"
                             " AND state='in_progress' AND origin=? AND provider_digest=? AND started_utc=?",
                             (run_id, plan["suite"], *info))
        _check(changed.rowcount == 1, "missing, completed or stale session")
        db.execute("INSERT INTO sessions VALUES(?,?,?,?,?)",
                   (run_id, plan["suite"], ended, canonical(receipts), checksum))
        db.executemany("INSERT INTO observations VALUES(?,?,?,?,?,?)",
                       ((run_id, plan["suite"], ident, canonical(obs), count, canonical(diff))
                        for ident, obs, count, diff in rows))
    return dict(session=run_id, origin=info[0], cases=len(rows),
                mismatches=sum(count > 0 for _, _, count, _ in rows),
                differing_words=sum(count for _, _, count, _ in rows))


def report(db):
    """Replay each stored comparison from word values before generating reports."""
    verify_index(db)
    _check(not db.execute("PRAGMA foreign_key_check").fetchone(), "broken evidence references")
    plan = manifest()
    sessions = []
    for rid, origin, provider, state, checksum, started, ended, receipt_json in db.execute(
            "SELECT a.id,origin,provider_digest,state,record_digest,started_utc,ended_utc,receipts FROM attempts AS a"
            " LEFT JOIN sessions AS s ON a.id=s.id WHERE a.suite=? ORDER BY started_utc,a.id", (plan["suite"],)):
        _check((state == "complete") == (checksum is not None), "inconsistent completion")
        if state != "complete":
            continue
        rows = list(db.execute("SELECT case_id,actual,differing_words,differences FROM observations WHERE session=?", (rid,)))
        values = {ident: json.loads(v) for ident, v, _, _ in rows}
        compared = list(_compare(plan, values, origin))
        receipts = json.loads(receipt_json)
        _check(_record_hash(rid, origin, provider, started, ended, plan, compared, receipts) == checksum, "changed session")
        _check(set(rows) == {(k, canonical(v), n, canonical(d)) for k, v, n, d in compared},
               "stored comparison disagrees")
        observations = [dict(id=k, actual=v, match=n == 0, differences=d) for k, v, n, d in compared]
        sessions.append(dict(id=rid, profile=plan["profile"], origin=origin, provider=provider,
                             started_utc=started, ended_utc=ended, suite=plan["suite"], observations=observations,
                             receipts=receipts, record_digest=checksum))
    sessions.extend(_imports(db, plan))
    return dict(schema=1, suite=plan["suite"], cases=plan["cases"], sessions=sessions,
                recovery_pending=_recovery_pending(db),
                published=published.rows(), attempts=dict(db.execute(
                    "SELECT state,count(*) FROM attempts WHERE suite=? GROUP BY state", (plan["suite"],))))
