# SPDX-License-Identifier: AGPL-3.0-or-later
"""Everything here is CPU-only, including the full simulated instrument exchange."""
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
import json
from pathlib import Path
import socket
import sqlite3
import struct
from tempfile import TemporaryDirectory
from threading import Thread
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from ceva_toolkit import evidence, hardware, monitor, program, ram
from ceva_toolkit.cli import main

PIN = "a4"*32
ROOT = Path(__file__).resolve().parents[1]
IDENTITY = dict(root=True, profile=ram.PROFILE, build="10.00.59.41", incremental="29024", transport_id="12")


def flipped(hex_text, offset):
    data = bytearray.fromhex(hex_text)
    data[offset] ^= 1
    return data.hex()


class FakePeer:
    """Runs only inside tests. No external process, hardware or persisted evidence."""
    def __init__(self, fault="", origin="mock"):
        self.fault, self.origin = fault, origin
        self.calls = []

    def exchange(self, req):
        assert "provider" not in req and "origin" not in req
        op = req["op"]
        self.calls.append(op)
        ack = monitor.expected_ack(req, self.origin, PIN)
        if self.fault == op:
            raise TimeoutError(op)
        if op == "inspect" and self.fault in ("stock", "volatile_only", "dma_idle", "exclusive_available"):
            ack[self.fault] = False
        if op == "case":
            inputs, outputs = ram.simulate(ram.job(req["case"], req["session"]))
            ack.update(input_hex=inputs.hex(), output_hex=outputs.hex())
            if self.fault == "mismatch":
                ack["output_hex"] = flipped(ack["output_hex"], 64+15*4)
            elif self.fault == "guard":
                ack["input_hex"] = flipped(ack["input_hex"], 0)
            elif self.fault == "stale":
                ack["output_hex"] = flipped(ack["output_hex"], -65)
            elif self.fault == "generation":
                ack["session"] = "b"*32
            elif self.fault == "type":
                ack["halted"] = 1
            elif self.fault == "duplicate":
                ack["sequence"] = 0
            elif self.fault == "extra":
                ack["unrelated"] = "untrusted"
            elif self.fault == "truncated":
                ack["output_hex"] = outputs[:-1].hex()
        if op == "release" and self.fault == "uncertain":
            ack["stock"] = False
        return ack


class MemoryTests(unittest.TestCase):
    def test_full_ram_images(self):
        spec = ram.manifest()
        self.assertEqual(len(spec["cases"]), 60)
        self.assertEqual(sum(len(c["expected"]) * 16 for c in spec["cases"]), 1280)
        for row in spec["cases"]:
            task = ram.job(row["id"], "5"*32)
            self.assertLessEqual(len(task.pmem), 240)
            self.assertEqual(ram.sha256(task.pmem).hexdigest(), row["program_sha256"])
            measured = ram.extract(task, *ram.simulate(task))
            self.assertEqual(measured, row["expected"], task.name)
            decoded = program.listing(program.asm.unswizzle_128(task.pmem))
            body = program.listing(program.assemble(row["source"]))
            stop = next(i for i, p in enumerate(body) if p["slots"] == ["halt"])
            idx = next(i for i, p in enumerate(decoded) if p["slots"] == body[0]["slots"])
            self.assertEqual([p["slots"] for p in decoded[idx:idx+stop]], [p["slots"] for p in body[:stop]])
            self.assertEqual(sum(p["slots"] == ["halt"] for p in decoded), 1)

    def test_stale_buffers_and_poison(self):
        task = ram.job("vadd16", "3"*32)
        i, out = ram.simulate(task)
        other = ram.job("vadd16", "4"*32)
        with self.assertRaisesRegex(ValueError, "echo"):
            ram.extract(other, other.inputs, out)
        for offset in (0, 63, -1, -64, -128):
            with self.assertRaises(ValueError):
                ram.extract(task, i, bytes.fromhex(flipped(out.hex(), offset)))
        for sentinel in (0xcccccccc, 0xd00d020f):
            changed = bytearray(out)
            struct.pack_into("<I", changed, 64+15*4, sentinel)
            with self.assertRaises(ValueError):
                ram.extract(task, i, bytes(changed))
        with self.assertRaises(ValueError):
            ram.job("unknown", "3"*32)


class SessionTests(unittest.TestCase):
    def setUp(self):
        self.ctx = evidence.database(":memory:")
        self.db = self.ctx.__enter__()
        self.addCleanup(self.ctx.__exit__, None, None, None)

    def test_separate_origins(self):
        self.assertEqual(monitor.simulate(self.db)["mismatches"], 0)
        fake = FakePeer("mismatch")
        result = monitor._collect(self.db, fake, "mock", PIN, "test")
        self.assertEqual(result["mismatches"], 60)
        info = evidence.report(self.db)
        self.assertEqual(len(info["published"]), 76)
        summary = hardware.summary(info)["origins"]
        self.assertEqual(summary["hardware"]["sessions"], 0)
        self.assertEqual(summary["simulator"]["cases"], 60)
        self.assertEqual(self.db.execute("SELECT count(*) FROM hardware_results").fetchone(), (0,))
        self.assertEqual(self.db.execute("SELECT sum(checked) FROM coverage").fetchone(), (120,))
        self.assertEqual(fake.calls[-3:], ["stop", "release", "verify"])

    def test_refuse_model_as_monitor(self):
        for t in ("offline", "12"):
            with self.assertRaises(ValueError):
                monitor._collect(self.db, monitor.ModelMonitor(), "hardware", PIN, t)
        for fault in ("stock", "volatile_only", "dma_idle", "exclusive_available"):
            fake = FakePeer(fault)
            with self.assertRaises(ValueError):
                monitor._collect(self.db, fake, "mock", PIN, "12")
            self.assertEqual(fake.calls, ["inspect"])
        with self.assertRaises(ValueError):
            monitor._collect(self.db, FakePeer(), "mock", "0"*64, "12")
        self.assertEqual(self.db.execute("SELECT count(*) FROM attempts").fetchone()[0], 0)

    def test_stop_after_first_hardware_difference(self):
        # A synthetic peer exercises the physical-session policy in memory.
        peer = FakePeer("mismatch", "hardware")
        result = monitor._collect(self.db, peer, "hardware", PIN, "12")
        self.assertEqual((result["cases"], result["differing_words"]), (1, 1))
        self.assertEqual(peer.calls, ["inspect", "acquire", "case", "stop", "release", "verify"])
        self.assertEqual(evidence.report(self.db)["sessions"][0]["observations"][0]["differences"], {"v2": [15]})

    def test_invalid_exchange_never_commits(self):
        for fault in ("guard", "stale", "generation", "duplicate", "truncated",
                      "extra", "type", "acquire", "case", "stop", "release", "verify", "uncertain"):
            peer = FakePeer(fault)
            with self.subTest(fault=fault), self.assertRaises((ValueError, OSError)):
                monitor._collect(self.db, peer, "mock", PIN, "test")
            self.assertEqual(peer.calls[-3:], ["stop", "release", "verify"])
        report = evidence.report(self.db)
        self.assertEqual(report["sessions"], [])
        self.assertEqual(report["attempts"], {"invalid": 9, "uncertain": 4})

    def test_unverified_recovery_blocks_next_attempt(self):
        with self.assertRaisesRegex(ValueError, "recovery"):
            monitor._collect(self.db, FakePeer("stop", "hardware"), "hardware", PIN, "12")
        with patch.object(monitor, "inspect_n3", return_value=IDENTITY), patch.object(monitor, "LocalMonitor") as conn:
            with self.assertRaisesRegex(ValueError, "previous"):
                monitor.measure(self.db, 4242, PIN)
            conn.assert_not_called()
        self.assertEqual(evidence.report(self.db)["attempts"], {"uncertain": 1})

    def test_replayed_session_id(self):
        with patch.object(monitor.secrets, "token_hex", return_value="9"*32):
            monitor.simulate(self.db)
            with self.assertRaises(sqlite3.IntegrityError):
                monitor.simulate(self.db)
        self.assertEqual(len(evidence.report(self.db)["sessions"]), 1)

    def test_replay_detects_corruption(self):
        monitor.simulate(self.db)
        for stmt in ("UPDATE observations SET actual='{}'", "UPDATE observations SET differing_words=9",
                     "UPDATE attempts SET origin='hardware'", "UPDATE attempts SET started_utc='altered'",
                     "UPDATE sessions SET ended_utc='altered'", "UPDATE published_reports SET source='altered'",
                     "UPDATE cases SET expected='{}'"):
            with self.subTest(stmt=stmt):
                self.db.execute("SAVEPOINT tamper")
                self.db.execute(stmt)
                with self.assertRaises(ValueError):
                    evidence.report(self.db)
                self.db.execute("ROLLBACK TO tamper")
                self.db.execute("RELEASE tamper")

    def test_local_wire_format(self):
        peer = FakePeer()
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(5)

            def serve():
                client, _ = listener.accept()
                with client, client.makefile("rb") as stream:
                    client.settimeout(5)
                    for line in stream:
                        ack = peer.exchange(json.loads(line))
                        client.sendall((ram.canonical(ack)+"\n").encode("ascii"))

            thread = Thread(target=serve, daemon=True)
            thread.start()
            with monitor.LocalMonitor(listener.getsockname()[1]) as conn:
                result = monitor._collect(self.db, conn, "mock", PIN, "test")
            thread.join(timeout=5)
            self.assertFalse(thread.is_alive())
            self.assertEqual(result["mismatches"], 0)
            self.assertEqual(peer.calls.count("case"), 60)
        with self.assertRaises(ValueError):
            monitor._unique([("ok", True), ("ok", False)])


class CliTests(unittest.TestCase):
    def test_usb_identity_only(self):
        def probe(lines):
            steps = iter(lines)
            with patch.object(monitor, "_adb_path", return_value="adb"), patch.object(
                    monitor.subprocess, "run", side_effect=lambda *a, **kw: SimpleNamespace(
                        returncode=0, stdout=next(steps))) as run:
                result = monitor.inspect_n3()
                return result, [c.args[0] for c in run.call_args_list]
        valid = ["List of devices attached\nfake device product:zv300 device:e3t_zv300 transport_id:12",
                 "fake", "0", "e3t_zv300", "10.00.59.41", "29024"]
        identity, calls = probe(valid)
        self.assertEqual(identity, IDENTITY)
        self.assertEqual(calls[0], ["adb", "devices", "-l"])
        self.assertEqual(calls[1], ["adb", "-d", "get-serialno"])
        self.assertTrue(all(cmd[:4] == ["adb", "-t", "12", "shell"] and cmd[4] in ("id", "getprop")
                            for cmd in calls[2:]))
        for index, bad in enumerate(("", "wrong", "2000", "other", "1", "2")):
            with self.subTest(index=index), self.assertRaises(ValueError):
                probe(valid[:index]+[bad]+valid[index+1:])

    def test_cmds_offline_and_reopen(self):
        with TemporaryDirectory() as tmp, redirect_stdout(StringIO()), redirect_stderr(StringIO()), \
                patch.object(monitor, "inspect_n3", side_effect=AssertionError("unexpected USB")):
            db = str(Path(tmp) / "test.sqlite")
            html = Path(tmp) / "report.html"
            self.assertEqual(main(["hardware", "init", "--db", db]), 0)
            self.assertEqual(main(["hardware", "simulate", "--db", db]), 0)
            self.assertEqual(main(["hardware", "report", "--db", db, "--html", str(html)]), 0)
            self.assertIn("toolya", html.read_text(encoding="utf-8"))
            self.assertEqual(main(["hardware", "report", "--db", db, "--html", db]), 1)
            self.assertEqual(main(["hardware", "plan"]), 0)
            with self.assertRaises(SystemExit):
                main(["hardware", "run", "--db", db])
            foreign = Path(tmp) / "other.db"
            with sqlite3.connect(foreign) as conn:
                conn.execute("CREATE TABLE unrelated(v)")
            conn.close()
            with self.assertRaisesRegex(ValueError, "unrelated"):
                with evidence.database(foreign, create=True):
                    self.fail()
