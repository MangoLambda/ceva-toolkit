# SPDX-License-Identifier: AGPL-3.0-or-later
"""Integrity and isolation checks for the offline evidence view."""
import json
import unittest

from ceva_toolkit.evidence_view import render
from ceva_toolkit import published


def example():
    source = "enc_vb_alu('vxor', 0, 1, 2)\nhalt"
    case = {"id": "xor", "source": source, "kind": "arithmetic", "instruction": "VB.vxor",
            "expected": {"v2": list(range(16))}}
    obs = {"id": "xor", "match": False, "actual": {"v2": list(range(15)) + [0xffffffff]}}
    session = {"id": "mock-1", "suite": "a"*64, "profile": "fixture", "origin": "mock",
               "observations": [obs]}
    return {"schema": 1, "suite": "a"*64, "cases": [case], "sessions": [session]}


def payload(html):
    return json.loads(html.split('id="evidence">', 1)[1].split("</script>", 1)[0])


class EvidenceView(unittest.TestCase):
    def test_published_examples_never_become_sessions(self):
        report = example()
        report["sessions"] = []
        report["published"] = published.rows()
        data = payload(render(report))
        self.assertEqual(data["sessions"], [])
        self.assertEqual(data["published"], report["published"])
        self.assertEqual(len(data["published"]), 76)
        timing = [r["inputs"] for r in data["published"] if r["inputs"]["kind"] == "timing"]
        self.assertEqual(sum(r["source_distance"] != r["packed_distance"] for r in timing), 11)

    def test_reject_forged_published_links_or_outputs(self):
        for field, value in (("source", "https://example.org"), ("outputs", [1]*16)):
            report = example()
            report["published"] = [{**published.rows()[0], field: value}]
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "pinned reference"):
                render(report)

    def test_only_public_fields_and_escaped_source(self):
        report = example()
        report["cases"][0]["source"] = "</script><script>outside()</script>"
        original = json.loads(json.dumps(report))
        report["sessions"][0]["extra"] = "local-message"
        report["cases"][0]["debug"] = "local-message"
        report["sessions"][0]["observations"][0]["raw"] = "local-message"
        page = render(report)
        self.assertEqual(payload(page), original)
        self.assertNotIn("local-message", page)
        self.assertNotIn("</script><script>outside()", page)
        self.assertNotIn("<script src=", page)
        self.assertIn("toolya — https://toolya.dev", page)
        self.assertIn("No hardware observations.", page)

    def test_empty_results_stay_empty(self):
        report = example()
        report["sessions"] = []
        self.assertEqual(payload(render(report)), report)
        report["cases"] = []
        self.assertEqual(payload(render(report)), report)

    def test_inconsistent_observations_rejected(self):
        for field, value in (("id", "missing"), ("match", True), ("match", 0),
                             ("actual", {"v3": [0]*16}), ("actual", {"v2": [0]*17}),
                             ("actual", {"v2": [True]*16}), ("actual", {"v2": [-1]*16}),
                             ("actual", {"v2": [1 << 32]*16})):
            report = example()
            report["sessions"][0]["observations"][0][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                render(report)

    def test_origin_and_scope(self):
        for field, value in (("origin", "unknown"), ("suite", "b"*64)):
            report = example()
            report["sessions"][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                render(report)
        for field in ("cases", "sessions", "observations"):
            report = example()
            container = report if field != "observations" else report["sessions"][0]
            container[field] *= 2
            with self.subTest(field=field), self.assertRaises(ValueError):
                render(report)

    def test_session_subset_keeps_unobserved_cases(self):
        report = example()
        report["cases"].append({**report["cases"][0], "id": "second", "source": ""})
        report["sessions"].append({**report["sessions"][0], "id": "sim-1", "origin": "simulator",
                                   "observations": [{"id": "second", "match": True,
                                                     "actual": {"v2": list(range(16))}}]})
        self.assertEqual(payload(render(report)), report)
