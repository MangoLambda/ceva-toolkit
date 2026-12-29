# SPDX-License-Identifier: AGPL-3.0-or-later
"""Synthetic ledger contention tests. No monitor or device is involved."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from threading import Barrier
import unittest
from unittest.mock import patch

from ceva_toolkit import evidence


PIN = "a" * 64
FIRST, SECOND = "1" * 32, "2" * 32


class ReservationTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "ledger.sqlite"
        with evidence.database(self.path, create=True) as db:
            self.version = db.execute("PRAGMA user_version").fetchone()

    def _race(self):
        ready = Barrier(2, timeout=10)

        def contender(run_id):
            with evidence.database(self.path) as db:
                # Both clients have passed the earlier read-only preflight.
                self.assertFalse(evidence.report(db)["recovery_pending"])
                ready.wait()
                try:
                    evidence.reserve(db, run_id, "hardware", PIN)
                except ValueError as error:
                    self.assertIn("previous hardware recovery", str(error))
                    return None
                self.assertFalse(db.in_transaction)
                return run_id

        with ThreadPoolExecutor(max_workers=2) as pool:
            acquired = [r for r in pool.map(contender, [FIRST, SECOND]) if r]
        self.assertEqual(len(acquired), 1)
        # Closing the winning client without cleanup simulates a lost host.
        with evidence.database(self.path) as db:
            self.assertEqual(db.execute("SELECT id,state FROM attempts").fetchall(),
                             [(acquired[0], "in_progress")])
            with self.assertRaisesRegex(ValueError, "previous hardware recovery"):
                evidence.reserve(db, "3"*32, "hardware", "b"*64)
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(), self.version)

    def test_contenders_on_current_ledger(self):
        self._race()

    def test_contenders_without_partial_index(self):
        with evidence.database(self.path) as db:
            db.execute("DROP INDEX IF EXISTS hardware_lease")
        self._race()

    def test_uncertain_across_reopen_and_offline_work(self):
        with evidence.database(self.path) as db:
            evidence.reserve(db, FIRST, "hardware", PIN)
            evidence.abort(db, FIRST, recovered=False)
        with evidence.database(self.path, create=True) as db:
            # A late abort acknowledgment cannot clear an unresolved attempt.
            evidence.abort(db, FIRST, recovered=True)
            for i, origin in enumerate(("mock", "simulator"), 3):
                evidence.reserve(db, str(i)*32, origin, PIN)
                evidence.abort(db, str(i)*32, recovered=True)
            with self.assertRaisesRegex(ValueError, "previous hardware recovery"):
                evidence.reserve(db, SECOND, "hardware", PIN)
            self.assertTrue(evidence.report(db)["recovery_pending"])
            self.assertEqual(db.execute("SELECT state FROM attempts WHERE id=?", (FIRST,)).fetchone(),
                             ("uncertain",))

    def test_other_suites_block_but_offline_attempts_do_not(self):
        with evidence.database(self.path) as db, evidence.database(self.path) as peer:
            evidence.reserve(db, "3"*32, "mock", PIN)
            evidence.abort(db, "3"*32, recovered=False)
            evidence.reserve(peer, FIRST, "hardware", PIN)
            evidence.abort(peer, FIRST, recovered=True)
            evidence.reserve(db, SECOND, "hardware", PIN)
            with db:
                db.execute("INSERT INTO suites VALUES(?,?,?,?)", ("e"*64, "other", "other", "{}"))
                db.execute("UPDATE attempts SET suite=? WHERE id=?", ("e"*64, SECOND))
            with self.assertRaisesRegex(ValueError, "previous hardware recovery"):
                evidence.reserve(peer, "4"*32, "hardware", "d"*64)
            self.assertTrue(evidence.report(peer)["recovery_pending"])

    def test_concurrent_abort_during_validation_wins(self):
        with evidence.database(self.path) as db, evidence.database(self.path) as peer:
            evidence.reserve(db, FIRST, "hardware", PIN)
            case = evidence.manifest()["cases"][0]
            next(iter(case["expected"].values()))[0] ^= 1  # first-case mismatch

            def interrupt(*args):
                evidence.abort(peer, FIRST, recovered=False)
                return "f" * 64

            with patch.object(evidence, "_record_hash", side_effect=interrupt):
                with self.assertRaisesRegex(ValueError, "stale session"):
                    evidence.commit(db, FIRST, {case["id"]: case["expected"]}, [])
            self.assertEqual(evidence.report(peer)["attempts"], {"uncertain": 1})
            self.assertEqual(peer.execute("SELECT count(*) FROM sessions").fetchone(), (0,))
            self.assertEqual(peer.execute("SELECT count(*) FROM observations").fetchone(), (0,))

    def test_failed_completion_cannot_release_attempt(self):
        with evidence.database(self.path) as db, evidence.database(self.path) as peer:
            evidence.reserve(db, FIRST, "hardware", PIN)
            db.execute("CREATE TEMP TRIGGER fail_write BEFORE INSERT ON observations "
                       "BEGIN SELECT RAISE(ABORT, 'write interrupted'); END")
            case = evidence.manifest()["cases"][0]
            next(iter(case["expected"].values()))[0] ^= 1
            with patch.object(evidence, "_record_hash", return_value="f"*64):
                with self.assertRaisesRegex(sqlite3.IntegrityError, "write interrupted"):
                    evidence.commit(db, FIRST, {case["id"]: case["expected"]}, [])
            self.assertEqual(evidence.report(peer)["attempts"], {"in_progress": 1})
            self.assertEqual(peer.execute("SELECT count(*) FROM sessions").fetchone(), (0,))
            with self.assertRaisesRegex(ValueError, "previous hardware recovery"):
                evidence.reserve(peer, SECOND, "hardware", PIN)
