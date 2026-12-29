# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compile the real controller with a mock HAL, then drive it over OS pipes."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory, TemporaryFile
from threading import Timer
import unittest
import zlib

from ceva_toolkit import bench_link as link, bench_server, evidence, monitor, ram

ROOT = Path(__file__).resolve().parents[1]
SID = "ab"*16
CLEANUP = ["stop", "release", "verify"]


class Pipe:
    def __init__(self, proc):
        self.proc = proc
        self.trace = []

    def write(self, data):
        n = self.proc.stdin.write(data)
        self.proc.stdin.flush()
        return n

    def read(self, size):
        return self.proc.stdout.read(size)


@contextmanager
def fixture(path, fault):
    with TemporaryFile() as log, subprocess.Popen(
            [str(path), fault], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log) as proc:
        watchdog = Timer(15, proc.kill)
        watchdog.start()
        port = Pipe(proc)
        try:
            yield link.Controller(port, "mock", link.MOCK_ID), port
        finally:
            try:
                proc.stdin.close()
                proc.wait(timeout=5)
                log.seek(0)
                port.trace[:] = [name for name in log.read().decode("ascii").splitlines()
                                 if name != "status"]
                port.result = proc.returncode
            finally:
                watchdog.cancel()
                if proc.poll() is None:
                    proc.kill()


class NativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.program = Path(cls.tmp.name) / ("fixture.exe" if os.name == "nt" else "fixture")
        cls.service = Path(cls.tmp.name) / ("service_test.exe" if os.name == "nt" else "service_test")
        cls.compile(cls.program, "tests/native/fixture.c", "bench/ceva_service.c")
        cls.compile(cls.service, "tests/native/service_test.c", "bench/ceva_service.c")

    @classmethod
    def compile(cls, target, *files):
        src = [str(ROOT / f) for f in ("bench/ceva_bench.c", *files)]
        include = str(ROOT / "bench")
        if os.name == "nt" and shutil.which("cl"):
            cmd = ["cl", "/nologo", "/std:c11", "/W4", "/WX", "/I"+include,
                   "/Fe:"+str(target), *src]
        elif shutil.which("cc") or shutil.which("gcc"):
            cmd = [shutil.which("cc") or shutil.which("gcc"), "-std=c99", "-Wall", "-Wextra",
                   "-Werror", "-I"+include, *src, "-o", str(target)]
        elif os.environ.get("CEVA_REQUIRE_NATIVE") == "1":
            raise RuntimeError("CI requires a C compiler")
        else:
            raise unittest.SkipTest("native controller tests require cc, gcc or a Visual Studio developer shell")
        subprocess.run(cmd, cwd=cls.tmp.name, check=True, timeout=60)

    def test_bounded_service(self):
        subprocess.run([str(self.service)], check=True, timeout=10)

    @unittest.skipUnless(os.name == "posix", "requires a POSIX pseudo-terminal")
    def test_serial_transport_with_virtual_port(self):
        import pty
        try:
            import serial
        except ImportError:
            self.skipTest("install the optional bench extra to test a virtual serial port")
        master, slave = pty.openpty()
        try:
            with serial.Serial(os.ttyname(slave), 115200, timeout=2, write_timeout=0.5) as stream, \
                    subprocess.Popen([str(self.program), "service"], stdin=master, stdout=master,
                                     stderr=subprocess.DEVNULL) as native:
                try:
                    device = link.Controller(stream, "mock", link.MOCK_ID)
                    device.exchange("inspect", SID)
                    device.exchange("acquire", SID)
                    for index, case in enumerate(ram.manifest()["cases"]):
                        raw = device.exchange("case", SID, index)
                        self.assertEqual(ram.extract(ram.job(case["id"], SID), *raw), case["expected"])
                    for op in CLEANUP:
                        device.exchange(op, SID)
                    self.assertEqual(native.wait(timeout=5), 0)
                finally:
                    if native.poll() is None:
                        native.terminate()
        finally:
            os.close(slave)
            os.close(master)

    def test_end_to_end(self):
        with fixture(self.program, "service") as (device, port), evidence.database(":memory:") as db:
            state = bench_server.Session(device, SID, "offline")
            with bench_server.listening(0) as server, ThreadPoolExecutor(max_workers=1) as pool:
                with monitor.LocalMonitor(server.getsockname()[1]) as peer:
                    conn, _ = server.accept()
                    with conn:
                        result = pool.submit(bench_server.serve, conn, state)
                        run = monitor._collect(db, peer, "mock", link.MOCK_ID, "offline", session=SID)
                        self.assertEqual(result.result(timeout=5), 0)
            self.assertEqual((run["cases"], run["differing_words"]), (60, 0))
            self.assertEqual(evidence.report(db)["sessions"][0]["origin"], "mock")
            self.assertEqual(db.execute("SELECT count(*) FROM hardware_results").fetchone()[0], 0)
        self.assertEqual(port.result, 0)
        self.assertEqual(port.trace, ["acquire"] + ["start", "wait", "readback"]*60 + CLEANUP)

    def test_no_acquire_on_failed_inspection(self):
        for fault in ("inspect", "busy"):
            with self.subTest(fault=fault), fixture(self.program, fault) as (device, port):
                with self.assertRaises(ValueError):
                    device.exchange("inspect", SID)
            self.assertEqual(port.trace, [])

    def test_automatic_stop_and_idempotent_receipts(self):
        for fault in ("acquire", "start", "wrong_program", "timeout", "clock", "dma", "halt",
                      "readback", "input", "guard", "stale", "blank", "poison"):
            with self.subTest(fault=fault):
                with fixture(self.program, fault) as (device, port):
                    device.exchange("inspect", SID)
                    with self.assertRaises(ValueError):
                        device.exchange("acquire", SID)
                        if fault != "acquire":
                            device.exchange("case", SID, 0)
                    for op in CLEANUP:
                        device.exchange(op, SID)
                self.assertEqual(port.result, 0)
                self.assertEqual(port.trace[-3:], CLEANUP)
                self.assertEqual(port.trace.count("stop"), 1)
                self.assertLessEqual(port.trace.count("start"), 1)
                if fault in ("wrong_program", "timeout", "clock", "dma", "halt"):
                    self.assertNotIn("readback", port.trace)

    def test_unconfirmed_recovery_stays_uncertain(self):
        for fault in CLEANUP:
            with self.subTest(fault=fault):
                with fixture(self.program, fault) as (device, port):
                    device.exchange("inspect", SID)
                    device.exchange("acquire", SID)
                    for i, op in enumerate(CLEANUP):
                        if i < CLEANUP.index(fault):
                            device.exchange(op, SID)
                        else:
                            with self.assertRaises(ValueError):
                                device.exchange(op, SID)
                self.assertEqual(port.trace, ["acquire"] + CLEANUP)
                self.assertEqual(port.result, 1)

    def test_disconnect_and_watchdog(self):
        for fault in ("ok", "idle", "disconnect"):
            with self.subTest(fault=fault):
                with fixture(self.program, fault) as (device, port):
                    device.exchange("inspect", SID)
                    device.exchange("acquire", SID)
                    if fault == "idle":
                        with self.assertRaises(ValueError):
                            device.exchange("case", SID, 0)
                self.assertEqual(port.trace, ["acquire"] + CLEANUP)

    def test_first_mismatch_survives_readback(self):
        with fixture(self.program, "mismatch") as (device, port):
            device.exchange("inspect", SID)
            device.exchange("acquire", SID)
            got = ram.extract(ram.job("vadd16", SID), *device.exchange("case", SID, 0))
            expected = ram.manifest()["cases"][0]["expected"]
            self.assertEqual(got["v2"][0], expected["v2"][0] ^ 1)
            for op in CLEANUP:
                device.exchange(op, SID)
        self.assertEqual(port.trace, ["acquire", "start", "wait", "readback"] + CLEANUP)

    def test_reject_bad_request_before_execution(self):
        for bad in ("magic", "crc", "session", "order", "control-slot", "unknown", "zero", "replay"):
            with self.subTest(bad=bad):
                with fixture(self.program, "ok") as (device, port):
                    device.exchange("inspect", SID)
                    device.exchange("acquire", SID)
                    token = ram.job("vadd16", SID).inputs[-128:-64]
                    if bad == "replay":
                        device.exchange("case", SID, 0)
                    raw = link.REQUEST.pack(
                        b"ABCD" if bad == "magic" else b"CBQ1",
                        bytes.fromhex("34"*16 if bad == "session" else SID),
                        {"unknown": 7, "control-slot": 4}.get(bad, 3),
                        int(bad in ("order", "replay")),
                        bytes(64) if bad in ("zero", "control-slot") else token)
                    port.write(raw + link.CRC.pack(zlib.crc32(raw) ^ int(bad == "crc")))
                    answer = port.read(30)
                    self.assertEqual(len(answer), 30)
                    self.assertEqual(answer[22], 1)
                    self.assertEqual(answer[24:26], b"\0\0")
                self.assertEqual(port.trace.count("start"), int(bad == "replay"))
                self.assertEqual(port.trace[-3:], CLEANUP)
