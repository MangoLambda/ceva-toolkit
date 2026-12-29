# SPDX-License-Identifier: AGPL-3.0-or-later
"""Render the inspected vector observations for a single suite, entirely offline."""
import json
from pathlib import Path
import re


def _required(condition, message):
    if not condition:
        raise ValueError(message)


def _fields(row, *names):
    _required(isinstance(row, dict), "expected an object")
    result = {}
    for name in names:
        value = row.get(name)
        _required(isinstance(value, str) and (name == "source" or value.strip()),
                  f"expected a string for {name}")
        result[name] = value
    return result


def _rows(parent, key):
    rows = parent.get(key)
    _required(isinstance(rows, list), f"expected a list for {key}")
    seen = set()
    for row in rows:
        name = _fields(row, "id")["id"]
        _required(name not in seen, f"duplicate id in {key}")
        seen.add(name)
        yield row


def _registers(row, field):
    regs = row.get(field)
    _required(isinstance(regs, dict) and regs, f"empty {field} registers")
    for name, words in regs.items():
        _required(isinstance(name, str) and name.strip(), "invalid register name")
        _required(isinstance(words, list) and len(words) == 16 and
                  all(type(w) is int and 0 <= w <= 0xffffffff for w in words),
                  f"expected 16 unsigned words per {field} register")
    return regs


def _project(report):
    """Validate observed results and expose only fields needed for the display."""
    _required(isinstance(report, dict) and type(report.get("schema")) is int and
              report["schema"] == 1, "expected evidence schema 1")
    suite = _fields(report, "suite")["suite"]
    _required(re.fullmatch("[0-9a-f]{64}", suite), "expected a suite SHA-256")
    cases, sessions = {}, []
    for row in _rows(report, "cases"):
        case = _fields(row, "id", "instruction", "kind", "source")
        case["expected"] = _registers(row, "expected")
        cases[case["id"]] = case
    for row in _rows(report, "sessions"):
        session = _fields(row, "id", "origin", "profile", "suite")
        _required(session["suite"] == suite, "cannot mix suites")
        _required(session["origin"] in ("simulator", "mock", "hardware", "reported"), "unknown origin")
        observations = []
        for obs in _rows(row, "observations"):
            _required(obs["id"] in cases, "observation for unknown case")
            expected = cases[obs["id"]]["expected"]
            actual = _registers(obs, "actual")
            _required(actual.keys() == expected.keys(), "register coverage differs")
            _required(obs.get("match") is (actual == expected), "inconsistent match flag")
            observations.append({"id": obs["id"], "actual": actual, "match": obs["match"]})
        sessions.append({**session, "observations": observations})
    data = {"schema": 1, "suite": suite, "cases": list(cases.values()), "sessions": sessions}
    if report.get("recovery_pending"):
        data["recovery_pending"] = True
    if "published" in report:
        from . import published
        reference = {r["id"]: r for r in published.rows()}
        data["published"] = []
        for row in _rows(report, "published"):
            # All links and source claims come from the pinned public examples.
            original = reference.get(row["id"])
            _required(original == row, "published example differs from the pinned reference")
            data["published"].append(original)
    return data


def render(report: dict) -> str:
    """Return a standalone report. Provenance is supplied by the evidence database."""
    data = json.dumps(_project(report), separators=(",", ":"), ensure_ascii=True)
    data = data.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    template = Path(__file__).with_name("evidence_template.html").read_text(encoding="utf-8")
    return template.replace("__EVIDENCE__", data)
