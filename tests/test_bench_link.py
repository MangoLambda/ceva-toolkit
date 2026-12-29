# SPDX-License-Identifier: AGPL-3.0-or-later
"""Byte-level checks against an in-memory peer. No serial port is opened."""
from binascii import crc32
import unittest
from unittest.mock import patch

from ceva_toolkit import bench_link, ram


SESSION = "00112233445566778899aabbccddeeff"
MOCK = "4d" * 32
OTHER = "9b" * 32
FAILURE = (ValueError, OSError)


def _frame(data):
    return data + crc32(data).to_bytes(4, "little")


def _reply(op, payload=b"", *, magic=b"CBR1", session=SESSION, seq=255, status=0, origin=0):
    # Use explicit byte offsets rather than the parser's own struct objects.
    header = magic + bytes.fromhex(session) + bytes((op, seq, status, origin))
    return _frame(header + len(payload).to_bytes(2, "little") + payload)


def _request(op, seq=255, token=bytes(64)):
    return _frame(b"CBQ1" + bytes.fromhex(SESSION) + bytes((op, seq)) + token)


def _identity(provider=MOCK):
    return bytes.fromhex(ram.manifest()["suite"] + provider)


class ByteStream:
    """Queue one response per write, as if reading a short USB transfer."""

    def __init__(self, *responses, chunk=7, short_write=False):
        self.timeout = 1
        self.responses = list(responses)
        self.requests = []
        self.pending = b""
        self.chunk = chunk
        self.short_write = short_write
        self.empty_reads = 0

    def write(self, data):
        self.requests.append(bytes(data))
        if self.pending or not self.responses:
            raise AssertionError("overlapping transaction or unexpected retry")
        self.pending = self.responses.pop(0)
        return len(data) - int(self.short_write)

    def read(self, n):
        if not self.pending:
            self.empty_reads += 1
            if self.empty_reads > 1:
                raise AssertionError("continued reading after a serial timeout")
            return b""
        size = min(n, self.chunk)
        data, self.pending = self.pending[:size], self.pending[size:]
        return data


def _mock(stream):
    return bench_link.Controller(stream, "mock", MOCK)


class BenchLinkTests(unittest.TestCase):
    def test_fragmented_session_and_exact_request_bytes(self):
        cases = ram.manifest()["cases"]
        jobs = [ram.job(item["id"], SESSION) for item in cases]
        buffers = [ram.simulate(task) for task in jobs]
        self.assertEqual(max(len(a) + len(b) for a, b in buffers), 1024)
        stream = ByteStream(
            _reply(1, _identity()), _reply(2),
            *(_reply(3, a + b, seq=i) for i, (a, b) in enumerate(buffers)),
            _reply(4), _reply(5), _reply(6),
        )
        link = _mock(stream)
        self.assertIsNone(link.exchange("inspect", SESSION))
        self.assertIsNone(link.exchange("acquire", SESSION))
        for i, task in enumerate(jobs):
            with self.subTest(case=task.name):
                pair = link.exchange("case", SESSION, i)
                self.assertEqual(pair, buffers[i])
                self.assertEqual(ram.extract(task, *pair), cases[i]["expected"])
        for op in ("stop", "release", "verify"):
            self.assertIsNone(link.exchange(op, SESSION))
        self.assertEqual(stream.requests, [
            _request(1), _request(2),
            *(_request(3, i, t.inputs[-128:-64]) for i, t in enumerate(jobs)),
            _request(4), _request(5), _request(6),
        ])
        self.assertEqual((stream.pending, stream.responses, stream.empty_reads), (b"", [], 0))

    def test_inspect_identity_and_origin(self):
        # Both channel identities here are synthetic. Neither enters a ledger.
        good = ByteStream(_reply(1, _identity(OTHER), origin=1), chunk=1)
        link = bench_link.Controller(good, "hardware", OTHER)
        self.assertIsNone(link.exchange("inspect", SESSION))
        self.assertEqual(good.requests, [_request(1)])
        for origin, pin, response in [
            ("hardware", OTHER, _reply(1, _identity(OTHER), origin=0)),
            ("hardware", OTHER, _reply(1, _identity(MOCK), origin=1)),
            ("mock", MOCK, _reply(1, _identity(), origin=1)),
            ("mock", MOCK, _reply(1, _identity(), origin=2)),
            ("mock", MOCK, _reply(1, _identity(OTHER))),
            ("mock", MOCK, _reply(1, bytes(32) + bytes.fromhex(MOCK))),
            ("mock", MOCK, _reply(1, _identity()[:-1])),
            ("mock", MOCK, _reply(1, _identity() + b"x")),
        ]:
            with self.subTest(origin=origin, response=response), self.assertRaises(FAILURE):
                bench_link.Controller(ByteStream(response), origin, pin).exchange("inspect", SESSION)

    def test_invalid_local_parameters_never_write(self):
        bad = [
            ("hardware", MOCK, "inspect", SESSION, 255),
            ("hardware", bench_link.monitor.MODEL_ID, "inspect", SESSION, 255),
            ("hardware", "0"*64, "inspect", SESSION, 255),
            ("hardware", OTHER[:-2], "inspect", SESSION, 255),
            ("mock", OTHER, "inspect", SESSION, 255),
            ("simulator", MOCK, "inspect", SESSION, 255),
            ("mock", MOCK, "bogus", SESSION, 255),
            ("mock", MOCK, "verify", "0"*32, 255),
            ("mock", MOCK, "verify", SESSION[:-2], 255),
            ("mock", MOCK, "verify", "g"*32, 255),
            ("mock", MOCK, "verify", SESSION, 0),
            ("mock", MOCK, "case", SESSION, -1),
            ("mock", MOCK, "case", SESSION, False),
            ("mock", MOCK, "case", SESSION, len(ram.manifest()["cases"])),
            ("mock", MOCK, "case", SESSION, 255),
        ]
        for origin, pin, op, sid, seq in bad:
            stream = ByteStream(_reply(6))
            with self.subTest(origin=origin, pin=pin, op=op, sid=sid, seq=seq):
                with self.assertRaises(FAILURE):
                    bench_link.Controller(stream, origin, pin).exchange(op, sid, seq)
                self.assertFalse(stream.requests)

    def test_wrong_echo_status_lengths_and_crc(self):
        valid = _reply(4)
        for response in [
            _reply(4, magic=b"CBR2"), _reply(4, session="12"*16), _reply(5),
            _reply(4, seq=0), _reply(4, status=1), _reply(4, origin=1),
            _reply(4, b"x"), _reply(4, bytes(1025)),
            valid[:-1] + bytes([valid[-1] ^ 1]),
        ]:
            stream = ByteStream(response)
            with self.subTest(header=response[:26]):
                with self.assertRaises(FAILURE):
                    _mock(stream).exchange("stop", SESSION)
                self.assertEqual(stream.requests, [_request(4)])

    def test_case_requires_exact_buffers_for_requested_index(self):
        task = ram.job(ram.manifest()["cases"][0]["id"], SESSION)
        payload = b"".join(ram.simulate(task))
        tampered = payload[:64] + bytes([payload[64] ^ 1]) + payload[65:]
        for response in [
            _reply(3, payload[:-1], seq=0), _reply(3, payload + b"x", seq=0),
            _reply(3, payload, seq=1), _reply(3, payload, seq=0, origin=1),
            _reply(3, payload, seq=0, status=4),
            _reply(3, tampered, seq=0)[:-4] + _reply(3, payload, seq=0)[-4:],
        ]:
            with self.subTest(size=len(response), header=response[:26]), self.assertRaises(FAILURE):
                _mock(ByteStream(response)).exchange("case", SESSION, 0)

    def test_valid_crc_does_not_excuse_damaged_guards_echo_or_unwritten_data(self):
        task = ram.job(ram.manifest()["cases"][0]["id"], SESSION)
        inputs, outputs = ram.simulate(task)
        payload = inputs + outputs
        for i in (0, 64, len(inputs)-1, len(inputs), len(payload)-128, len(payload)-1):
            changed = payload[:i] + bytes([payload[i] ^ 1]) + payload[i+1:]
            with self.subTest(index=i), self.assertRaises(FAILURE):
                _mock(ByteStream(_reply(3, changed, seq=0))).exchange("case", SESSION, 0)
        poison = inputs + outputs[:64] + ram.BLANK + outputs[128:]
        with self.assertRaises(FAILURE):
            _mock(ByteStream(_reply(3, poison, seq=0))).exchange("case", SESSION, 0)

    def test_bounded_error_frame_leaves_cleanup_commands_aligned(self):
        stream = ByteStream(_reply(2, b"busy", status=1), _reply(4), _reply(5), _reply(6))
        link = _mock(stream)
        with self.assertRaises(FAILURE):
            link.exchange("acquire", SESSION)
        for op in ("stop", "release", "verify"):
            self.assertIsNone(link.exchange(op, SESSION))
        self.assertEqual(stream.requests, [_request(2), _request(4), _request(5), _request(6)])

    def test_single_deadline_even_when_a_fragment_arrives(self):
        stream = ByteStream(_reply(6), chunk=1)
        link = _mock(stream)
        with patch.object(bench_link, "time") as clock:
            clock.monotonic.side_effect = [0.0, 0.0, bench_link.DEADLINE + 1]
            with self.assertRaises(TimeoutError):
                link.exchange("verify", SESSION)
        self.assertEqual(stream.requests, [_request(6)])

    def test_partial_transfers_do_not_retry(self):
        full = _reply(1, _identity())
        for cut in (0, 1, 25, 26, 27, 89, 90, 93):
            stream = ByteStream(full[:cut], chunk=3)
            with self.subTest(cut=cut):
                with self.assertRaises(FAILURE):
                    _mock(stream).exchange("inspect", SESSION)
                self.assertEqual(stream.requests, [_request(1)])
        stream = ByteStream(_reply(2), short_write=True)
        with self.assertRaises(FAILURE):
            _mock(stream).exchange("acquire", SESSION)
        self.assertEqual(stream.requests, [_request(2)])
