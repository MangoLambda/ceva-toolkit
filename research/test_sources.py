# SPDX-License-Identifier: AGPL-3.0-or-later
"""Public input controls based on a generated fixture. No network requests."""
from contextlib import contextmanager
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from common import sha
import sources


@contextmanager
def sample_folder():
    with tempfile.TemporaryDirectory() as tmp:
        with patch.object(sources, "ISA_TABLES", {"sample.csv": sha(b"ab\n")}):
            yield Path(tmp)


class SourcesTest(unittest.TestCase):
    def test_missing_tables_need_explicit_fetch(self):
        with sample_folder() as path, patch("urllib.request.urlopen") as fetch:
            with self.assertRaisesRegex(ValueError, "missing sample.csv"):
                sources.isa_tables(path)
            fetch.assert_not_called()

    def test_reject_bad_download_before_write(self):
        with sample_folder() as path, patch("urllib.request.urlopen", return_value=io.BytesIO(b"bad")):
            with self.assertRaisesRegex(ValueError, "hash mismatch"):
                sources.isa_tables(path, fetch=True)
            self.assertFalse((path/"sample.csv").exists())

    def test_bound_to_revision_and_cached(self):
        with sample_folder() as path, patch("urllib.request.urlopen", return_value=io.BytesIO(b"ab\n")) as fetch:
            sample, = sources.isa_tables(path, fetch=True)
            expected = f"https://raw.githubusercontent.com/LAP87/OpenDJI/{sources.ISA}/findings/dsp/data/sample.csv"
            fetch.assert_called_once_with(expected, timeout=40)
            self.assertEqual(sample.read_bytes(), b"ab\n")
            sample.write_bytes(b"ab\r\n")
            self.assertEqual(sources.isa_tables(path, fetch=True), [sample])
            sample.write_bytes(b"abc\n")
            with self.assertRaisesRegex(ValueError, "changed table"):
                sources.isa_tables(path, fetch=True)
            self.assertEqual(fetch.call_count, 1)
