# SPDX-License-Identifier: AGPL-3.0-or-later
"""Replay filtered N3 receiver measurements using only Python integer arithmetic."""
import csv
import json
import re
from collections import Counter
from pathlib import Path

DATA = Path(__file__).resolve().parents[1] / "findings" / "n3"
MASK = 0xffffffff
SHIFTS = {0: 16, 2: 15, 5: 12, 9: 10, 14: 5}
COUNTS = dict(load=120, store=60, conditional_store=100, scale=60,
              clear=60, branch=60, reduce=38, energy=36, energy_load=20,
              conjugate=20, accumulate=16)
BRANCHES = {"8BD4 2000": "positive", "8BD4 3011": "below_one",
            "8BD4 1208": "nonzero", "89D4 3010": "below_one",
            "8BD4 3010": "below_one", "8BD4 1000": "nonzero"}


def check(ok, message):
    if not ok:
        raise ValueError(message)


def signed(x, bits):
    sign = 1 << (bits - 1)
    return (x & (sign - 1)) - (x & sign)


def energy(x):
    return (signed(x, 16) ** 2 + signed(x >> 16, 16) ** 2) & MASK


def product(x, y, shift):
    a, b = signed(x, 16), signed(x >> 16, 16)
    c, d = signed(y, 16), signed(y >> 16, 16)
    real = (a * c + b * d) >> shift
    imag = (b * c - a * d) >> shift
    return (real & 65535) | ((imag & 65535) << 16)


def reduce8(x, old):
    result = old.copy()
    for i in (0, 8):
        result[i] = sum(x[i:i+8]) & MASK
    return result


def load_delta(cells):
    """Only the two fixed forms and the tested immediate scale."""
    head, body, *tail = cells
    check(body & 0x7fc7 == 0x4000, "load bits")
    if not tail:
        check(head & 0xdff8 == 0x8760, "plain load")
        return 0
    check(len(tail) == 1 and head & 0xdfe0 == 0xc740 and tail[0] & 0xfc00 == 0x3800,
          "offset load")
    return 16 * signed((tail[0] << 2) | ((head >> 1) & 3), 12)


def word(x):
    return type(x) is int and 0 <= x <= MASK


def replay(r):
    kind, key = r["test"], r["encoding"]
    cells = [int(x, 16) for x in key.split()]
    for name, value in r.items():
        if isinstance(value, list):
            check(len(value) == 16 and all(map(word, value)), name)
        elif name in ("seed", "omit", "relative"):
            check(type(value) is bool, name)
        elif name not in ("test", "encoding", "companion", "predicted"):
            check(word(value), name)
    if kind in ("energy", "accumulate"):
        check(cells[0] == (0xaf78 if kind == "energy" else 0xafa1), "square form")
        result = [energy(x) for x in r["x"]]
        if kind == "accumulate":
            result = [(a + b) & MASK for a, b in zip(result, r["old"], strict=True)]
        check(result == r["result"], "energy")
    elif kind == "energy_load":
        check(key == "AF78 107A" and r["companion"] == "E741 C018 3801", "members")
        check([energy(x) for x in r["x"]] == r["energy_only"] == r["energy"], "parallel power")
        check(r["memory"] == r["load_only"] == r["loaded"] and r["step"] == 64, "parallel load")
    elif kind == "reduce":
        check(key in ("BFF3 5960", "BFF3 59A0", "BFF3 59C0"), "reduction form")
        check(reduce8(r["x"], r["old"]) == r["result"], "two reductions")
    elif kind in ("conjugate", "scale"):
        def products(n):
            return [product(a, b, n) for a, b in zip(r["x"], r["y"], strict=True)]
        if kind == "conjugate":
            check(key in ("D6AD 0B19 38E0", "D6AD 001D 38E0"), "product form")
            check(products(16) == r["result"], "conjugate product")
        else:
            mode = cells[1] - 0xc600
            check(cells[0] == 0xbff5 and mode in SHIFTS, "scale mode")
            check(products(14) == r["before"] == r["restored"], "scale control")
            check(products(SHIFTS[mode]) == r["product"], "scaled product")
    elif kind == "clear":
        check(key in ("BFF4 559C", "BFF4 55BC"), "clear form")
        index = int(key == "BFF4 55BC")
        rows = [r["first"], r["second"]]
        rows[index] = [0] * 16
        check(rows == [r["after_first"], r["after_second"]], "selective clear")
    elif kind == "load":
        step = load_delta(cells)
        check(r["memory"] == r["loaded"], "loaded words")
        check(step == r["predicted"] and r["step"] == step & MASK, "load delta")
    elif kind == "store":
        steps = {"87C0 40C0": 64, "C7C1 4010 3E03": 0}
        source = r["x"] if key == "87C0 40C0" else [
            x ^ y for x, y in zip(r["x"], r["mask"], strict=True)]
        check(source == r["stored"] == r["source_after"], "stored words")
        check(r["step"] == steps[key] and r["r2_step"] == 0, "store delta")
    elif kind == "conditional_store":
        check(cells[1] & 0x8000 and len({r["old"], r["sc"], r["acc"]}) == 3, "controls")
        check(r["unflagged_on"] == r["acc"] and r["off"] == r["old"]
              and r["on"] == r["sc"], "conditional source")
        check(not r["relative"] or r["on"] == 0, "pointer-relative result")
        check(r["off_delta"] == 0 and r["on_delta"] == (4 if cells[1] & 64 else 0),
              "conditional delta")
    elif kind == "branch":
        value = signed(r["x"], 32)
        tests = dict(positive=value > 0, nonzero=value != 0, below_one=value < 1)
        taken = r["seed"] if r["omit"] else tests[BRANCHES[key]]
        check(r["forward"] != r["fall"] and
              r["observed"] == r["forward" if taken else "fall"], "branch marker")
    else:
        raise ValueError("unknown panel")


def inventory(rows):
    forms = {}
    for r in rows:
        key = r["encoding"]
        check(key not in forms and re.fullmatch(r"[0-9A-F]{4}( [0-9A-F]{4}){0,5}", key), "key")
        flags = [r[x] for x in ("standalone", "matched_packet", "first_after_reboot")]
        check(set(flags) <= {"0", "1"} and "1" in flags[:2], "scope")
        forms[key] = tuple(map(int, flags))
    check(Counter(forms.values()) == {(1, 0, 0): 1993, (1, 1, 0): 105,
                                      (1, 0, 1): 876, (1, 1, 1): 18, (0, 1, 1): 164},
          "coverage totals")
    return forms


def audit():
    with (DATA / "hardware-coverage.csv").open(encoding="utf8", newline="") as f:
        forms = inventory(csv.DictReader(f))
    rows = [json.loads(line) for line in (DATA / "receiver-trials.jsonl").read_text(
        encoding="utf8").splitlines()]
    check(Counter(r["test"] for r in rows) == COUNTS, "panel counts")
    keys = {r["encoding"] for r in rows}
    check(len(keys) == 129 and keys <= forms.keys(), "trial subjects")
    for n, r in enumerate(rows, 1):
        try:
            scope = 1 if r["test"] == "energy_load" else 0
            check(forms[r["encoding"]][scope], "scope mismatch")
            if scope:
                check(forms[r["companion"]][1], "load companion")
            replay(r)
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            raise ValueError(f"trial {n} ({r['encoding']}): {exc}") from exc
    return forms, rows


if __name__ == "__main__":
    forms, rows = audit()
    print(len(forms), "observed forms,", sum(c for a, b, c in forms.values()),
          "first observed after the first verified software reboot")
    print(len(rows), "filtered trials passed across", len(COUNTS), "panels")
