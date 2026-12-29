# SPDX-License-Identifier: AGPL-3.0-or-later
"""Synthetic reports only. No monitor or stored hardware reports needed."""
import unittest

from ceva_toolkit import isa1, ram
from ceva_toolkit.isa1_results import parse


def fixture(batch, generation):
    """Create a complete, synthetic, predicted-output service transcript."""
    prefix = f"isa1 gen={generation} "
    events = [
        f"mrs: generation={generation} wide=0 filter=1",
        "mrs: idle_cookie=1",
        "mrs: done=1 elapsed_us=12 tick_delta=3 boots_delta=1 counters_ok=1 poll_err=0",
        "mrs: output bytes=2624 mismatches=0 all_match=1 total_ms=23",
        prefix + "stop=1",
    ]
    guard = [0xa5a5a5a5] * 16
    for i, values in enumerate([guard, *batch["expected"], guard]):
        events.append(prefix + f"row={i} " + " ".join(f"{v:08x}" for v in values))
    events.extend([prefix + "complete=1", "service: stock radio verified", "service: isa1 recovery=0"])
    return "\n".join(events)


def _replace_word(text, row, lane, value):
    lines = text.splitlines()
    words = lines[5+row].split()
    words[3+lane] = value
    lines[5+row] = " ".join(words)
    return "\n".join(lines)


class Capture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.batches = isa1.batches()
        cls.generation = "1234abcd"
        cls.report = fixture(cls.batches[0], cls.generation)

    def test_all_cases_preserve_register_order(self):
        refs = {c["id"]: c["expected"] for c in ram.manifest()["cases"]}
        observed = []
        for variant in self.batches:
            with self.subTest(batch=variant["id"]):
                report = fixture(variant, self.generation)
                # Test ordinary log framing. No headers or free text should survive.
                prefixed = "\r\n".join("I/bench: " + s for s in report.splitlines())
                result = parse("unrelated status\r\n" + prefixed + "\r\n")
                expected = {key: refs[key] for key in variant["cases"]}
                self.assertEqual(result, dict(batch=variant["id"], generation=self.generation,
                                              measurements=expected))
                self.assertEqual(list(result["measurements"]), variant["cases"])
                observed.extend(result["measurements"])
        self.assertEqual(observed, list(refs))

    def test_real_differences_are_retained(self):
        variant = self.batches[-1]
        expected = {c["id"]: c["expected"] for c in ram.manifest()["cases"]
                    if c["id"] in variant["cases"]}
        pos = 1 + sum(map(len, expected.values()))
        name = variant["cases"][-1]
        reg = sorted(expected[name])[-1]
        expected[name][reg][-1] ^= 1
        text = _replace_word(fixture(variant, self.generation), pos, 15,
                             f"{expected[name][reg][-1]:08x}")
        self.assertEqual(parse(text)["measurements"], expected)

    def test_missing_duplicate_or_exchanged_event(self):
        lines = self.report.splitlines()
        for i in range(len(lines)):
            swapped = lines.copy()
            swapped[i], swapped[i-1] = swapped[i-1], swapped[i]
            for malformed in (lines[:i] + lines[i+1:], lines[:i] + [lines[i]] + lines[i:], swapped):
                with self.subTest(i=i), self.assertRaises(ValueError):
                    parse("\n".join(malformed))
        for malformed in (self.report + "\n" + self.report,
                          self.report.replace("isa1 gen=", "isa1 gen=bad isa1 gen=", 1),
                          self.report + "\nisa1 gen=bad"):
            with self.assertRaises(ValueError):
                parse(malformed)

    def test_generation_and_startup(self):
        with self.assertRaises(ValueError):
            parse(self.report, previous={self.generation})
        for gen in ("00000000", "1234ABCD", "abcdefg1", "123", "123456789"):
            with self.subTest(gen=gen), self.assertRaises(ValueError):
                parse(fixture(self.batches[0], gen))
        for before, after in (
            ("wide=0", "wide=1"), ("filter=1", "filter=0"), ("idle_cookie=1", "idle_cookie=0"),
            ("done=1", "done=0"), ("tick_delta=3", "tick_delta=0"), ("boots_delta=1", "boots_delta=2"),
            ("counters_ok=1", "counters_ok=0"), ("poll_err=0", "poll_err=1"), ("bytes=2624", "bytes=0"),
            ("mismatches=0", "mismatches=1"), ("all_match=1", "all_match=0"), ("stop=1", "stop=0"),
            ("complete=1", "complete=0"), ("stock radio verified", "stock radio unavailable"),
            ("recovery=0", "recovery=1"), ("1234abcd row=8", "1234abcf row=8"),
            ("1234abcd stop", "1234abcdx stop"), ("1234abcd complete", "abcdef01 complete"),
        ):
            with self.subTest(before=before), self.assertRaises(ValueError):
                parse(self.report.replace(before, after, 1))

    def test_dirty_recovery(self):
        for warning in ("POWER CYCLE", "recovery failed", "recovery required",
                        "STOP timed out", "stock radio failed", "stale generation", "\0"):
            with self.subTest(warning=warning), self.assertRaises(ValueError):
                parse(self.report + "\n" + warning)

    def test_exact_row_shape(self):
        for value in ("", "1", "000000000", "aaaafffz", "+0000000", "FFFFFFFF", "00000000 00000000"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                parse(_replace_word(self.report, 2, 1, value))
        with self.assertRaises(ValueError):
            parse(self.report.replace("row=7 ", "row=07 "))

    def test_guards_tag_reference_and_padding(self):
        batch = self.batches[-1]
        text = fixture(batch, self.generation)
        for row in (0, 1, 13, 14, 15):
            with self.subTest(row=row), self.assertRaises(ValueError):
                parse(_replace_word(text, row, 15, "ff22ff22"))

    def test_unwritten_word_or_reused_tag(self):
        for word in ("cccccccc", "a5a5a5a5", "d00d020f", "d00d0200"):
            with self.subTest(marker=word), self.assertRaises(ValueError):
                parse(_replace_word(self.report, 2, 15, word))
        lines = self.report.splitlines()
        lines[7] = lines[6].replace("row=1 ", "row=2 ")
        with self.assertRaises(ValueError):
            parse("\n".join(lines))


if __name__ == "__main__":
    unittest.main()
