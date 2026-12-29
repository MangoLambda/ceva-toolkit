# SPDX-License-Identifier: AGPL-3.0-or-later
"""Offline, versioned instruction reference with no backend imports."""
from __future__ import annotations

import json
from pathlib import Path
import re

_DATA = Path(__file__).parent / "data"


def _catalog():
    return json.loads((_DATA / "catalog.json").read_text(encoding="utf-8"))


def records() -> list[dict]:
    """Return independent copies of all qualified mnemonic groups."""
    return _catalog()["records"]


def _search_text(entry):
    yield from (entry[k] for k in ("mnemonic", "unit", "effect", "simulation", "assembly", "decoding"))
    yield from entry["aliases"]
    for example in entry["examples"]:
        for key in ("encoder", "text", "openofdm", "cells"):
            yield example[key] or ""
    for fixed in entry["fixed"]:
        yield fixed["text"]
        yield fixed["cells"]
    for layout in entry["layouts"]:
        yield layout["pattern"]
        yield layout["fixed"]


def search(query: str = "") -> list[dict]:
    """Find names, aliases, functions, semantics or hex cells. Rank direct hits first."""
    target = re.sub(r"\b0x(?=[0-9a-f]{4}\b)", "", query.lower()).strip()
    hits = []
    for row in records():
        words = " ".join(_search_text(row)).lower()
        if all(term in words for term in target.split()):
            names = [row["id"], row["id"].split(".")[-1], *(a.lower() for a in row["aliases"])]
            rank = 0 if target in names else 1 if any(target in n for n in names) else 2
            hits.append((rank, row))
    return [row for _, row in sorted(hits, key=lambda hit: hit[0])]


def describe(query: str = "") -> str:
    """Format one exact operation or a compact list of partial matches."""
    hits = search(query)
    if not hits:
        return f"No instruction matches {query!r}."
    exact = [e for e in hits if query.lower().strip() in
             (e["id"], e["id"].split(".")[-1], *(a.lower() for a in e["aliases"]))]
    if len(exact) == 1:
        hits = exact
    if len(hits) > 1:
        return "\n".join(f"{e['mnemonic']:<15} {e['simulation']:<12} {e['syntax']}" for e in hits)
    entry = hits[0]
    lines = [
        entry["mnemonic"], entry["effect"], "",
        f"Assembly   {entry['assembly']}", f"Decoding   {entry['decoding']}",
        f"Simulator  {entry['simulation']} (example dispatch only)",
        "Examples in 16-bit execution order",
    ]
    for example in entry["examples"]:
        lines.append(f"  {example['cells']:<20} {example['model']:<12} {example['encoder'] or example['text']}")
        if example["text"] and example["encoder"]:
            suffix = "" if example["text_roundtrip"] else " (encoding changes on assembly)"
            lines.append(f"  {'':<20} {'E420Z':<12} {example['text']}{suffix}")
        if "caveat" in example:
            lines.append(f"  {example['caveat']}")
    if entry["distances"]:
        lines.append("Strict model distances in issue packets")
        for kind, readers in entry["distances"].items():
            lines.append(f"  {kind} -> " + ", ".join(f"{k} {v}" for k, v in readers.items()))
    else:
        lines.append("No tracked output timing for these examples.")
    if "timing_note" in entry:
        lines.append(entry["timing_note"])
    lines.append(f"Bit layouts  {len(entry['layouts'])}    Fixed examples  {len(entry['fixed'])}")
    lines.extend(f"  {key}  {link}" for key, link in entry["sources"].items())
    return "\n".join(lines)


def render_html(data: dict | None = None) -> str:
    """Build the portable, self-contained reference. All content is embedded."""
    page = (_DATA / "reference.html").read_text(encoding="utf-8")
    encoded = json.dumps(_catalog() if data is None else data, ensure_ascii=False, separators=(",", ":"))
    return page.replace("__CATALOG__", encoded.replace("<", "\\u003c").replace("&", "\\u0026"))
