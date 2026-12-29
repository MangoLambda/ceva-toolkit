# SPDX-License-Identifier: AGPL-3.0-or-later
"""Host-side orchestration for a fixed, volatile, independently reviewed bench.

The only ADB operations in this module read identity. A separate lab monitor
must own the hardware interface. ADB root grants no DSP capabilities here.
"""
from __future__ import annotations
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import time

from . import evidence, ram


def _require(ok, message):
    if not ok:
        raise ValueError(message)


def _adb_path():
    binary = shutil.which("adb")
    if binary:
        return binary
    roots = [Path(os.environ[k]) for k in ("ANDROID_HOME", "ANDROID_SDK_ROOT") if os.environ.get(k)]
    if os.environ.get("LOCALAPPDATA"):
        roots.append(Path(os.environ["LOCALAPPDATA"]) / "Android" / "Sdk")
    for root in roots:
        path = root / "platform-tools" / ("adb.exe" if os.name == "nt" else "adb")
        if path.is_file():
            return str(path)
    raise ValueError("ADB unavailable. No session started")


def inspect_n3():
    """Select a single USB transport. Return no serial or free-form device strings."""
    adb = _adb_path()

    def query(*args):
        try:
            p = subprocess.run([adb, *args], stdin=subprocess.DEVNULL, capture_output=True,
                               encoding="utf-8", errors="replace", timeout=5, check=False)
        except (OSError, subprocess.TimeoutExpired):
            raise ValueError("ADB unavailable or timed out") from None
        _require(p.returncode == 0, "ADB identity read failed")
        return p.stdout.strip()

    lines = [v for v in query("devices", "-l").splitlines()
             if v.strip() and not v.startswith(("List of devices", "*"))]
    _require(len(lines) == 1 and re.search(r"^\S+\s+device\s", lines[0]), "need exactly one authorized N3")
    _require(re.search(r"\bdevice:(?:e3t_)?zv300\b", lines[0]), "unexpected device profile")
    target = re.search(r"\btransport_id:(\d+)\b", lines[0])
    _require(target, "missing ADB transport ID")
    _require(query("-d", "get-serialno") == lines[0].split()[0], "requires a direct USB connection")
    prefix = ("-t", target[1], "shell")
    _require(query(*prefix, "id", "-u") == "0", "root unavailable. Stopping")
    _require(query(*prefix, "getprop", "ro.product.device") in ("zv300", "e3t_zv300"), "non-N3 product")
    _require(query(*prefix, "getprop", "ro.dji.build.version").split("|")[0] == "10.00.59.41"
             and query(*prefix, "getprop", "ro.build.version.incremental") == "29024",
             "unsupported firmware")
    return dict(root=True, profile=ram.PROFILE, build="10.00.59.41", incremental="29024",
                transport_id=target[1])


def _unique(entries):
    obj = dict(entries)
    _require(len(obj) == len(entries), "duplicate monitor field")
    return obj


class LocalMonitor:
    """Bounded JSON-lines exchange with one operator-selected loopback service."""

    def __init__(self, port):
        _require(type(port) is int and 1024 <= port <= 65535, "invalid monitor port")
        self.port = port

    def __enter__(self):
        self.sock = socket.create_connection(("127.0.0.1", self.port), timeout=3)
        return self

    def __exit__(self, *exc):
        self.sock.close()

    def exchange(self, request):
        deadline = time.monotonic() + 5
        self.sock.settimeout(5)
        self.sock.sendall((ram.canonical(request) + "\n").encode("ascii"))
        data = bytearray()
        while b"\n" not in data:
            t = deadline - time.monotonic()
            _require(t > 0, "monitor deadline exceeded")
            self.sock.settimeout(t)
            chunk = self.sock.recv(4096)
            _require(chunk and len(data)+len(chunk) <= 8192, "missing or oversized monitor reply")
            data.extend(chunk)
        _require(data.count(b"\n") == 1 and data.endswith(b"\n"), "unexpected pipelined reply")
        return json.loads(data.decode("ascii"), object_pairs_hook=_unique)


MODEL_ID = ram.digest(["CevaSim", "553294f11bfec0ed770c15904479abb6e59abbfb5715f5b832c59785dbc29507"])


class ModelMonitor:
    """Exercise the full request and result checks without a physical device."""

    def exchange(self, req):
        _require(req.get("transport_id") == "offline" and "origin" not in req, "model only")
        fields = expected_ack(req, "simulator", MODEL_ID)
        if req["op"] == "case":
            inputs, outputs = ram.simulate(ram.job(req["case"], req["session"]))
            fields.update(input_hex=inputs.hex(), output_hex=outputs.hex())
        return fields


def expected_ack(req, origin, provider):
    """Exact response contract, excluding variable readback fields."""
    return dict(req, origin=origin, provider=provider, **ram.ACK[req["op"]])


def _request(peer, context, receipts, op, **extra):
    request = {**context, "op": op, **extra}
    # The monitor must identify itself independently. Never disclose the
    # expected digest or allow the peer to choose the host provenance.
    origin, provider = request.pop("origin"), request.pop("provider")
    wanted = expected_ack(request, origin, provider)
    response = peer.exchange(request.copy())
    _require(type(response) is dict, "invalid monitor reply")
    response = response.copy()
    result = []
    if op == "case":
        for k in ("input_hex", "output_hex"):
            data = response.pop(k, None)
            _require(type(data) is str and re.fullmatch("[0-9a-f]{128,1152}", data), "invalid scratch data")
            result.append(bytes.fromhex(data))
    _require(ram.canonical(wanted) == ram.canonical(response), f"invalid {op} acknowledgment")
    receipt = {k: v for k, v in response.items() if k not in context}
    if result:
        receipt["scratch_sha256"] = ram.sha256(b"".join(result)).hexdigest()
    receipts.append(receipt)
    return result


def _collect(db, peer, origin, provider, transport_id, *, check_link=None, session=None):
    plan = ram.manifest()
    if session is None:
        session = secrets.token_hex(16)
    from .bench_link import check_session
    check_session(session)
    context = dict(abi=ram.ABI, session=session, profile=ram.PROFILE, suite=plan["suite"],
                   provider=provider, transport_id=transport_id, origin=origin)
    # The inspection must be non-mutating. Reserve before attempting ownership.
    receipts = []
    _request(peer, context, receipts, "inspect")
    evidence.reserve(db, session, origin, provider)
    values = {}
    recovered = False
    try:
        try:
            _request(peer, context, receipts, "acquire")
            for seq, item in enumerate(plan["cases"]):
                task = ram.job(item["id"], session)
                raw = _request(peer, context, receipts, "case", sequence=seq, case=item["id"],
                               program_sha256=item["program_sha256"])
                values[task.name] = ram.extract(task, *raw)
                if values[task.name] != item["expected"]:
                    # Preserve the first divergent case for analysis. Never
                    # launch another job on a diverging physical monitor.
                    if origin == "hardware":
                        break
        finally:
            # Also attempt controlled cleanup on an ambiguous acquire or Ctrl-C.
            # A release must be a safe recovery request even if STOP timed out.
            try:
                _request(peer, context, receipts, "stop")
            finally:
                try:
                    _request(peer, context, receipts, "release")
                finally:
                    _request(peer, context, receipts, "verify")
                    if check_link is not None:
                        check_link()
            recovered = True
    except BaseException:
        evidence.abort(db, session, recovered=recovered)
        if not recovered:
            raise ValueError("STOP or stock recovery unconfirmed. Stop testing and verify device state") from None
        raise
    try:
        return evidence.commit(db, session, values, receipts)
    except BaseException:
        evidence.abort(db, session, recovered=True)
        raise


def simulate(db):
    return _collect(db, ModelMonitor(), "simulator", MODEL_ID, "offline")


def measure(db, port, provider, *, session=None):
    """Only for a separately reviewed hardware monitor supporting this exact ABI."""
    from .bench_link import check_provider, check_session
    check_provider("hardware", provider)
    if session is not None:
        check_session(session)
    identity = inspect_n3()
    _require(not db.execute("SELECT 1 FROM attempts WHERE origin='hardware' AND state IN "
                            "('in_progress','uncertain')").fetchone(), "previous hardware recovery unverified")
    def check():
        _require(inspect_n3() == identity, "ADB identity or transport changed")
    with LocalMonitor(port) as peer:
        return _collect(db, peer, "hardware", provider, identity["transport_id"],
                        check_link=check, session=session)
