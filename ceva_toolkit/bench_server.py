# SPDX-License-Identifier: AGPL-3.0-or-later
"""Single-use, loopback-only monitor for the fixed arithmetic fixture."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import secrets
import socket
import time

from . import monitor, ram
from .bench_link import Controller, MOCK_ID, check, check_provider, check_session, serial_port

RECOVERY = ("stop", "release", "verify")


class Session:
    """Require a fresh inspection and an exact in-order prefix of the manifest."""

    def __init__(self, device, session, transport):
        check_session(session)
        check_provider(device.origin, device.provider)
        self.device = device
        self.plan = ram.manifest()
        self.base = dict(session=session, abi=ram.ABI, profile=ram.PROFILE,
                         suite=self.plan["suite"], transport_id=transport)
        self.stage = "inspect"
        self.index = 0
        self.pending = []
        self.failed = self.uncertain = self.mismatch = False

    def validate(self, req):
        check(type(req) is dict and type(req.get("op")) is str, "invalid request")
        op = req["op"]
        expected = dict(self.base, op=op)
        check(op == self.stage or (op == "stop" and self.stage == "case"),
              "invalid operation order")
        if op == "case":
            item = self.plan["cases"][self.index]
            expected.update(sequence=self.index, case=item["id"], program_sha256=item["program_sha256"])
        check(op != "done" and ram.canonical(req) == ram.canonical(expected),
              "unexpected session, case or request fields")
        return op

    def cleanup_step(self):
        op = self.pending.pop(0)
        self.stage = self.pending[0] if self.pending else "done"
        try:
            self.device.exchange(op, self.base["session"])
        except BaseException:
            self.uncertain = True
            raise

    def disconnect(self):
        """Never restart a job. Attempt each remaining recovery action once."""
        while self.pending:
            try:
                self.cleanup_step()
            except (OSError, ValueError):
                self.failed = True
        if self.uncertain:
            raise ValueError("bench recovery unconfirmed. Stop testing and verify stock state")

    def handle(self, req):
        op = self.validate(req)
        session = self.base["session"]
        extra = {}
        try:
            if op in RECOVERY:
                self.cleanup_step()
            elif op == "inspect":
                self.device.exchange(op, session)
                self.stage = "acquire"
            elif op == "acquire":
                # Ownership can change even if acquisition loses its reply.
                self.pending = list(RECOVERY)
                self.stage = "stop"
                self.device.exchange(op, session)
                self.stage = "case"
            else:
                self.stage = "stop"
                inputs, outputs = self.device.exchange(op, session, self.index)
                actual = ram.extract(ram.job(req["case"], session), inputs, outputs)
                extra = dict(input_hex=inputs.hex(), output_hex=outputs.hex())
                self.mismatch |= actual != self.plan["cases"][self.index]["expected"]
                self.index += 1
                if self.index < len(self.plan["cases"]) and not self.mismatch:
                    self.stage = "case"
        except (OSError, ValueError):
            self.failed = True
            if op == "inspect":
                self.stage = "done"
            # Keep the connection available for explicit cleanup receipts.
            # Never turn a failed operation into a successful acknowledgment.
            return {"error": op}
        return {**monitor.expected_ack(req, self.device.origin, self.device.provider), **extra}


def _receive(conn):
    frame = bytearray()
    deadline = time.monotonic() + 5
    while b"\n" not in frame:
        wait = deadline - time.monotonic()
        check(wait > 0, "client request timed out")
        conn.settimeout(wait)
        data = conn.recv(2048)
        check(data and len(frame)+len(data) <= 2048, "missing or oversized request")
        frame.extend(data)
    check(frame.endswith(b"\n") and frame.count(b"\n") == 1, "pipelined requests refused")
    try:
        return json.loads(frame.decode("ascii"), object_pairs_hook=monitor._unique)
    except RecursionError:
        raise ValueError("invalid request nesting") from None


def serve(conn, state):
    """One controller, one connection, one session, then exit."""
    try:
        while state.stage != "done":
            reply = state.handle(_receive(conn))
            conn.settimeout(2)
            conn.sendall((ram.canonical(reply) + "\n").encode("ascii"))
    finally:
        state.disconnect()
    check(not state.failed, "one or more fixture operations failed")
    check(state.mismatch or state.index == len(state.plan["cases"]), "session stopped early")
    return 3 if state.mismatch else 0


@contextmanager
def listening(port):
    check(type(port) is int and (port == 0 or 1024 <= port <= 65535), "invalid monitor port")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        listener.bind(("127.0.0.1", port))
        listener.listen(1)
        listener.settimeout(90)
        yield listener


def physical(name, port, provider):
    """Explicitly attended serial bench only. No automatic discovery or loading."""
    check_provider("hardware", provider)
    identity = monitor.inspect_n3()
    session = secrets.token_hex(16)
    with listening(port) as listener:
        print(json.dumps(dict(monitor_port=listener.getsockname()[1], session=session,
                              expires_in_seconds=90)), flush=True)
        conn, _ = listener.accept()
        with conn:
            # Validate the one-use session before opening the physical port.
            first = _receive(conn)
            state = Session(Controller(None, "hardware", provider), session, identity["transport_id"])
            state.validate(first)
            with serial_port(name) as stream:
                state.device.stream = stream
                reply = state.handle(first)
                conn.sendall((ram.canonical(reply) + "\n").encode("ascii"))
                return serve(conn, state)


class _Offline:
    origin = "mock"
    provider = MOCK_ID

    @staticmethod
    def exchange(op, session, sequence=255):
        if op == "case":
            case = ram.manifest()["cases"][sequence]
            return ram.simulate(ram.job(case["id"], session))


def rehearse(db):
    """Run the actual loopback monitor with a CPU model in place of the serial fixture."""
    token = secrets.token_hex(16)
    state = Session(_Offline(), token, "offline")
    with listening(0) as listener, ThreadPoolExecutor(max_workers=1) as pool:
        with monitor.LocalMonitor(listener.getsockname()[1]) as peer:
            conn, _ = listener.accept()
            with conn:
                future = pool.submit(serve, conn, state)
                try:
                    result = monitor._collect(db, peer, "mock", MOCK_ID, "offline", session=token)
                finally:
                    peer.sock.close()
                    future.result(timeout=10)
    return result
