# SPDX-License-Identifier: AGPL-3.0-or-later
"""Parse one isolated 16-row ISA1 diagnostic report, without any transport.

Only generation, batch identifier and measured words leave this parser.
Comparisons with numerical predictions belong in the evidence ledger.
"""
import re

from . import ram
from .isa1 import POISON, batches


_GUARD = [0xa5a5a5a5] * 16
_POISON = frozenset(POISON)
_MARKER = re.compile(
    r"\b(?:service:\s*(?:isa1|stock radio)\b|isa1\b|"
    r"mrs:\s*(?:generation|idle_cookie|done|output)\b)", re.ASCII | re.IGNORECASE)
_WARNING = re.compile(
    r"\b(?:power[\s_-]*cycle|recovery[\s:_-]*(?:fail\w*|warning|needed|required)|"
    r"(?:stock radio|stop)[\s:_-]*(?:fail\w*|timeout|timed out)|stale generation)\b",
    re.ASCII | re.IGNORECASE)
_START = re.compile(r"mrs: generation=([0-9a-f]{8}) wide=0 filter=1")
_DONE = re.compile(r"mrs: done=1 elapsed_us=[0-9]+ tick_delta=[1-9][0-9]* "
                   r"boots_delta=1 counters_ok=1 poll_err=0")
_OUTPUT = re.compile(r"mrs: output bytes=2624 mismatches=0 all_match=1 total_ms=[0-9]+")
_ROW = re.compile(r"isa1 gen=([0-9a-f]{8}) row=([0-9]{1,2})((?: [0-9a-f]{8}){16})")


def _events(text):
    if not isinstance(text, str) or "\0" in text or "\ufffd" in text:
        raise ValueError("invalid report text")
    if _WARNING.search(text):
        raise ValueError("recovery warning or stale session")
    events = []
    for line in text.splitlines():
        found = _MARKER.search(line)
        if found:
            if len(events) == 24 or _MARKER.search(line, found.end()):
                raise ValueError("duplicate or mixed ISA1 events")
            # Ignore logging prefixes and trailing spaces, never event suffixes.
            events.append(line[found.start():].rstrip(" \t"))
    if len(events) != 24:
        raise ValueError("need one complete ISA1 session")
    return events


def parse(text, *, previous=()):
    """Validate a report and preserve differences in the batch's payload.

    Pass earlier eight-digit generation strings in previous for replay
    detection. A standalone report cannot establish freshness on its own.
    """
    events = _events(text)
    start = _START.fullmatch(events[0])
    if not start or start[1] == "00000000" or start[1] in previous:
        raise ValueError("wrong settings or stale generation")
    generation = start[1]
    if (events[1] != "mrs: idle_cookie=1" or not _DONE.fullmatch(events[2])
            or not _OUTPUT.fullmatch(events[3])):
        raise ValueError("ISA1 startup comparison failed")
    prefix = f"isa1 gen={generation} "
    if events[4] != prefix + "stop=1":
        raise ValueError("ISA1 STOP not confirmed")
    if events[-3:] != [prefix + "complete=1", "service: stock radio verified",
                       "service: isa1 recovery=0"]:
        raise ValueError("incomplete ISA1 capture or stock recovery")

    rows = []
    for index, event in enumerate(events[5:21]):
        row = _ROW.fullmatch(event)
        if not row or row[1] != generation or row[2] != str(index):
            raise ValueError("invalid ISA1 row generation, order or shape")
        rows.append([int(word, 16) for word in row[3].split()])
    if rows[0] != _GUARD or rows[15] != _GUARD:
        raise ValueError("ISA1 guard changed")

    plans = batches()
    matches = [b for b in plans if b["tag"] == rows[1]]
    if len(matches) != 1:
        raise ValueError("unknown or ambiguous ISA1 batch tag")
    batch = matches[0]
    expected = batch["expected"]
    if len(expected) != 14 or rows[1] != expected[0] or rows[14] != expected[13]:
        raise ValueError("ISA1 reference control mismatch")
    layout = {c["id"]: sorted(c["expected"]) for c in ram.manifest()["cases"]}
    measurements = {}
    pos = 2
    for name in batch["cases"]:
        if name in measurements or not layout.get(name):
            raise ValueError("invalid ISA1 case mapping")
        registers = {}
        for reg in layout[name]:
            if pos >= 14:
                raise ValueError("ISA1 payload exceeds fixed scratch area")
            words = rows[pos]
            if (0xcccccccc in words or 0xa5a5a5a5 in words or _POISON.intersection(words)
                    or any(words == b["tag"] for b in plans)):
                raise ValueError("ISA1 result contains a sentinel or repeated tag")
            registers[reg] = words
            pos += 1
        measurements[name] = registers
    if not measurements or rows[pos:14] != expected[pos-1:13]:
        raise ValueError("invalid ISA1 payload or padding")
    return {"generation": generation, "batch": batch["id"], "measurements": measurements}
