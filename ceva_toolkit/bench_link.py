# SPDX-License-Identifier: AGPL-3.0-or-later
"""Bounded wire protocol to a dedicated fixture with resident arithmetic tests.

The data channel accepts a slot number and a freshness challenge. It has no
address, program data, register-write, shell or device-management commands.
"""
from contextlib import contextmanager
import os
from pathlib import Path
import re
import struct
import time
import zlib

from . import monitor, ram

REQUEST = struct.Struct("<4s16sBB64s")
REPLY = struct.Struct("<4s16sBBBBH")
CRC = struct.Struct("<I")
OPS = dict(inspect=1, acquire=2, case=3, stop=4, release=5, verify=6)
MOCK_ID = "4d"*32
DEADLINE = 3.5


def check(ok, message):
    if not ok:
        raise ValueError(message)


def check_provider(origin, provider):
    check(origin in ("mock", "hardware") and type(provider) is str and
          re.fullmatch("[0-9a-f]{64}", provider), "invalid bench identity")
    if origin == "hardware":
        check(provider not in (MOCK_ID, monitor.MODEL_ID, "0"*64), "invalid physical build ID")
    else:
        check(provider == MOCK_ID, "unknown mock fixture")


def check_session(session):
    check(type(session) is str and re.fullmatch("[0-9a-f]{32}", session)
          and session != "0"*32, "invalid bench session")


def _read(stream, length, deadline):
    data = bytearray()
    while len(data) < length:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("bench reply deadline")
        stream.timeout = remaining
        chunk = stream.read(length-len(data))
        if not chunk or time.monotonic() > deadline:
            raise TimeoutError("incomplete bench reply")
        data.extend(chunk)
        check(len(data) <= length, "unexpected trailing data")
    return bytes(data)


class Controller:
    """Exchange one frame at a time. Both endpoints enforce the same fixture table."""

    def __init__(self, stream, origin, provider):
        check_provider(origin, provider)
        self.stream = stream
        self.origin = origin
        self.provider = provider
        self.plan = ram.manifest()

    def exchange(self, op, session, sequence=255):
        check_session(session)
        check(type(op) is str and op in OPS and type(sequence) is int, "invalid bench operation")
        token = bytes(64)
        expected_length = 64 if op == "inspect" else 0
        if op == "case":
            check(0 <= sequence < len(self.plan["cases"]), "invalid resident slot")
            task = ram.job(self.plan["cases"][sequence]["id"], session)
            token = task.inputs[-128:-64]
            expected_length = len(task.inputs) + len(task.outputs)
        else:
            check(sequence == 255, "unexpected slot")
        sid = bytes.fromhex(session)
        body = REQUEST.pack(b"CBQ1", sid, OPS[op], sequence, token)
        frame = body + CRC.pack(zlib.crc32(body))
        deadline = time.monotonic() + DEADLINE
        if self.stream.write(frame) != len(frame):
            raise OSError("short bench write")
        header = _read(self.stream, REPLY.size, deadline)
        magic, reply_sid, code, slot, status, kind, size = REPLY.unpack(header)
        check(size <= 1024, "oversized bench reply")
        # Consume one bounded reply, including errors. Never scan for a new
        # header or retry a command on a stream whose framing is uncertain.
        data = _read(self.stream, size + CRC.size, deadline)
        payload, checksum = data[:-CRC.size], data[-CRC.size:]
        check(CRC.pack(zlib.crc32(header + payload)) == checksum, "invalid bench CRC")
        check((magic, reply_sid, code, slot, kind) ==
              (b"CBR1", sid, OPS[op], sequence, int(self.origin == "hardware")),
              "bench origin, session or operation changed")
        check(status == 0 and size == expected_length, f"bench failed {op} or returned invalid length")
        if op == "inspect":
            check(payload == bytes.fromhex(self.plan["suite"] + self.provider),
                  "bench suite or reviewed build does not match")
        if op == "case":
            split = len(task.inputs)
            raw = payload[:split], payload[split:]
            ram.extract(task, *raw)
            return raw


@contextmanager
def serial_port(name):
    """Open only an explicitly selected local lab serial port, never a URL."""
    if os.name == "nt":
        check(re.fullmatch(r"COM[1-9][0-9]{0,3}", name, re.ASCII | re.I), "expected a COM port")
    else:
        path = Path(name).resolve()
        check(path.is_relative_to("/dev") and path.is_char_device() and
              path.name.startswith(("tty", "cu.")), "expected a local serial device")
        name = str(path)
    try:
        import serial
    except ImportError:
        raise ValueError("install the optional bench extra to use a serial fixture") from None
    if not hasattr(serial, "Serial"):
        raise ValueError("pyserial is required for a serial fixture")
    options = {"exclusive": True} if os.name == "posix" else {}
    port = serial.Serial(port=None, baudrate=115200, timeout=DEADLINE, write_timeout=0.5, **options)
    try:
        port.port = name
        port.rts = port.dtr = False
        port.open()
        yield port
    finally:
        port.close()
