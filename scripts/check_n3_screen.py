# SPDX-License-Identifier: AGPL-3.0-or-later
"""Validate filtered N3 results and optionally emit the public atlas review queue."""
import argparse
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

DATA = Path(__file__).resolve().parents[1] / "findings" / "n3"
IMAGE = "b1b0892e62a2e37c89ad0a27ac0712d62c9768349c77e50bdd41ea90cf156eda"
PANEL_CASES = dict(paired=90, offset=600, indexed=600, wide=180,
                   prefix=60, stepbank=60, stepio=51, overflow=9)
FORMULAS = {
    "n": lambda n: n,
    "x": lambda x: x,
    "x+n": lambda x, n: x + n,
    "x+y": lambda x, y: x + y,
    "x-y": lambda x, y: x - y,
    "2*x+y": lambda x, y: 2*x + y,
    "4*x+y": lambda x, y: 4*x + y,
}


def check(ok, issue):
    if not ok:
        raise ValueError(issue)


def read(name):
    with (DATA / name).open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def example(row):
    args = {k: int(row[k]) for k in ("x", "y", "n") if row[k]}
    result = FORMULAS[row["formula"]](**args) & 0xffffffff
    check(f"{result:08X}" == row["low_word"], f"low word at {row['encoding']}")


def route(row, forms):
    scope, key = row["scope"], row["encoding"]
    if scope == "Orphan prefixes":
        return "prefix ownership"
    if scope != "Unknown slots":
        return "provisional"
    if (scope, key) in forms:
        return "review measured scope"
    if not int(row["standalone"]):
        return "bundle only"
    # The section and standalone counts are marginal totals. The one main site
    # of this mixed-section form is bundled, the one loader site is standalone.
    if not int(row["main_sites"]) or key == "B3B6 001E":
        return "loader standalone"
    return "open main standalone"


def inventory():
    meta = json.loads((DATA / "summary.json").read_text(encoding="utf8"))
    check(meta["sha256"] == IMAGE, "input revision")
    atlas = read("encodings.csv")
    forms = {(r["scope"], r["encoding"]): r for r in atlas}
    check(len(atlas) == len(forms) == meta["forms"] == 13444, "atlas identity")
    cases, ties = Counter(), Counter()
    seen = defaultdict(set)
    for r in read("hardware-screen.csv"):
        key, panel = (r["scope"], r["encoding"]), r["panel"]
        check(key[0] == "Unknown slots" and key in forms, key)
        a = forms[key]
        check(int(a["standalone"]) and int(a["main_sites"]) and key[1] != "B3B6 001E", key)
        check(panel in PANEL_CASES and panel not in seen[key], key)
        seen[key].add(panel)
        n = int(r["target_cases"])
        check(n > 0, key)
        cases[panel] += n
        example(r)
        models = r["compatible_models"]
        check(bool(models) == (panel not in ("paired", "offset")), key)
        if "|" in models:
            ties[panel] += 1
    check(cases == PANEL_CASES and sum(cases.values()) == 1650, "target cases")
    check(ties == {"stepio": 13, "wide": 88}, "ambiguous panels")
    check(len(seen) == 800, "hardware coverage")
    repeats = [v for v in seen.values() if len(v) > 1]
    check(len(repeats) == 9 and all(v == {"stepbank", "overflow"} for v in repeats), "retests")
    check(sum(int(forms[k]["standalone"]) for k in seen) == 1154, "standalone locations")
    queue = []
    for r in atlas:
        item = {k: r[k] for k in ("scope", "encoding", "family", "confidence", "sites", "standalone")}
        item["review"] = route(r, seen)
        queue.append(item)
    counts = Counter(r["review"] for r in queue)
    check(counts == {"review measured scope": 800, "open main standalone": 5037,
                     "loader standalone": 18, "bundle only": 7510,
                     "provisional": 21, "prefix ownership": 58}, counts)
    check(sum(int(r["standalone"]) for r in queue if r["review"] == "open main standalone") == 8428,
          "open locations")
    return queue


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--queue", type=Path, help="new CSV path for all atlas rows")
    args = parser.parse_args()
    queue = inventory()
    print("809 examples, 800 distinct forms, 1,154 standalone sites, 101 tied panels")
    for label, count in sorted(Counter(r["review"] for r in queue).items()):
        print(label, count)
    if args.queue:
        with args.queue.open("x", encoding="utf8", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(queue[0]))
            w.writeheader()
            w.writerows(queue)


if __name__ == "__main__":
    main()
