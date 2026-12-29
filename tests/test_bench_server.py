# SPDX-License-Identifier: AGPL-3.0-or-later
"""Observe both host endpoints, including teardown when the client goes away."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from queue import Queue
import socket
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch, MagicMock

from ceva_toolkit import bench_link, bench_server as server, evidence, monitor, ram
from ceva_toolkit.cli import main


SID = "1f"*16
PIN = "c9"*32


class FakeDevice:
    origin = "hardware"
    provider = PIN

    def __init__(self, fault):
        self.fault = fault
        self.ops = []

    def exchange(self, op, session, sequence=255):
        self.ops.append(op)
        if self.fault == op:
            raise TimeoutError(op)
        if op == "case":
            case = ram.manifest()["cases"][sequence]
            inputs, outputs = ram.simulate(ram.job(case["id"], session))
            if self.fault == "difference":
                data = bytearray(outputs)
                data[64] ^= 1
                outputs = bytes(data)
            return inputs, outputs


def request(state, op, **fields):
    return dict(state.base, op=op, **fields)


class MonitorTests(unittest.TestCase):
    def test_rehearse_cli(self):
        with TemporaryDirectory() as tmp, redirect_stdout(StringIO()) as out, \
                patch.object(monitor, "inspect_n3", side_effect=AssertionError("unexpected ADB")), \
                patch.object(server, "serial_port", side_effect=AssertionError("unexpected serial port")):
            db, html = Path(tmp)/"history.db", Path(tmp)/"bench.html"
            self.assertEqual(main(["hardware", "rehearse", "--db", str(db), "--html", str(html)]), 0)
            data = json.loads(out.getvalue())
            self.assertEqual(data["origins"]["mock"], dict(sessions=1, cases=60, mismatched_cases=0))
            self.assertEqual(data["origins"]["hardware"]["cases"], 0)
            self.assertTrue(html.is_file())
            with evidence.database(db) as saved:
                self.assertEqual(evidence.report(saved)["sessions"][0]["origin"], "mock")

    def test_session_and_manifest_binding(self):
        for bad in (dict(case="unknown"), dict(sequence=False), dict(sequence=1), dict(extra=1),
                    dict(program_sha256="a"*64), dict(transport_id="2"), dict(abi="new"),
                    dict(session="0"*32), dict(profile="wrong"), dict(suite="0"*64)):
            device = FakeDevice("ok")
            state = server.Session(device, SID, "1")
            state.handle(request(state, "inspect"))
            state.handle(request(state, "acquire"))
            first = state.plan["cases"][0]
            job = request(state, "case", case=first["id"], sequence=0, program_sha256=first["program_sha256"])
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                state.handle({**job, **bad})
            state.disconnect()
            state.disconnect()
            self.assertEqual(device.ops, ["inspect", "acquire", "stop", "release", "verify"])

    def test_no_physical_port_before_attended_session_match(self):
        for invalid in (b'{"op":"inspect","op":"inspect"}\n', b'{}\n{}\n', b'{"op":"inspect"}\n',
                        b'x'*2100, b'{"op":"acquire"}\n', b'\xff\n'):
            client, conn = socket.socketpair()
            with self.subTest(invalid=invalid[:12]), client, conn, \
                    patch.object(server, "listening") as listening, patch.object(server, "print"), \
                    patch.object(monitor, "inspect_n3", return_value=dict(transport_id="10")), \
                    patch.object(server, "serial_port", side_effect=AssertionError("unexpected port")):
                sock = listening.return_value.__enter__.return_value
                sock.getsockname.return_value = ("127.0.0.1", 12345)
                sock.accept.return_value = (conn, None)
                client.sendall(invalid)
                with self.assertRaises(ValueError):
                    server.physical("mock", 0, PIN)

    def test_cleanup_on_disconnect_or_bad_request(self):
        for bad in (None, b'{"op":"case"}\n', b'[]\n', b'{"op":"stop","op":"release"}\n'):
            with self.subTest(bad=bad):
                device = FakeDevice("ok")
                state = server.Session(device, SID, "1")
                client, conn = socket.socketpair()
                with client, conn, ThreadPoolExecutor(max_workers=1) as pool:
                    client.settimeout(3)
                    task = pool.submit(server.serve, conn, state)
                    for op in ("inspect", "acquire"):
                        client.sendall((ram.canonical(request(state, op))+"\n").encode())
                        self.assertEqual(json.loads(client.recv(2048))["op"], op)
                    if bad:
                        client.sendall(bad)
                    client.shutdown(socket.SHUT_WR)
                    with self.assertRaises((OSError, ValueError)):
                        task.result(timeout=5)
                self.assertEqual(device.ops, ["inspect", "acquire", "stop", "release", "verify"])

    def test_two_process_contract_with_faults(self):
        # Both endpoints use real loopback sockets. The USB/serial ends are replaced
        # entirely. Even the intentional hardware-policy rows exist in memory only.
        for fault in ("ok", "difference", "inspect", "acquire", "case", "stop", "release", "verify"):
            with self.subTest(fault=fault), evidence.database(":memory:") as db:
                device, started = FakeDevice(fault), Queue()
                identity = dict(transport_id="10")
                with patch.object(monitor, "inspect_n3", return_value=identity), \
                        patch.object(server, "serial_port", return_value=nullcontext(None)), \
                        patch.object(server, "Controller", return_value=device), \
                        patch.object(server, "print", side_effect=lambda msg, **_: started.put(json.loads(msg))), \
                        ThreadPoolExecutor(max_workers=1) as pool:
                    task = pool.submit(server.physical, "mock", 0, PIN)
                    args = started.get(timeout=5)
                    def run():
                        return monitor.measure(db, args["monitor_port"], PIN, session=args["session"])
                    if fault in ("ok", "difference"):
                        data = run()
                        self.assertEqual(data["cases"], 60 if fault == "ok" else 1)
                        self.assertEqual(data["differing_words"], int(fault == "difference"))
                        self.assertEqual(task.result(timeout=5), 0 if fault == "ok" else 3)
                    else:
                        with self.assertRaises(ValueError):
                            run()
                        with self.assertRaises(ValueError):
                            task.result(timeout=5)
                        self.assertEqual(evidence.report(db)["sessions"], [])
                self.assertEqual(evidence.report(db)["recovery_pending"], fault in server.RECOVERY)
                if fault == "inspect":
                    self.assertEqual(device.ops, ["inspect"])
                else:
                    self.assertEqual(device.ops[-3:], list(server.RECOVERY))
                    self.assertEqual(device.ops.count("stop"), 1)
                    if fault == "difference":
                        self.assertEqual(device.ops.count("case"), 1)

    def test_no_urls_or_model_provider(self):
        with self.assertRaises(ValueError):
            with bench_link.serial_port("socket://localhost:1234"):
                self.fail()
        with patch.object(monitor, "inspect_n3", side_effect=AssertionError("unexpected USB")):
            for pin in (bench_link.MOCK_ID, monitor.MODEL_ID, "0"*64, "bad"):
                with self.assertRaises(ValueError):
                    server.physical("mock", 0, pin)

    def test_explicit_serial_settings_and_close_on_failure(self):
        serial = MagicMock()
        with patch.dict(sys.modules, {"serial": serial}), patch.object(bench_link.os, "name", "nt"):
            with self.assertRaises(TimeoutError):
                with bench_link.serial_port("COM77") as port:
                    self.assertEqual(port.port, "COM77")
                    self.assertFalse(port.rts or port.dtr)
                    raise TimeoutError()
            self.assertEqual(serial.Serial.call_args.kwargs["baudrate"], 115200)
            port.open.assert_called_once()
            port.close.assert_called_once()
