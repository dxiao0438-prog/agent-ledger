#!/usr/bin/env python3
"""Tests: clean chain passes; four tampering attacks are caught and located."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import ledger


def build(path: Path, n: int = 20):
    for i in range(n):
        ledger.append_entry(path, actor=f"agent-{i % 3}", action="tool_call",
                            payload=f"payload-{i}",
                            ts=f"2026-12-11T10:{i:02d}:00+00:00")


def rewrite(path: Path, entries):
    path.write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in entries),
                    encoding="utf-8")


class LedgerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "ledger.jsonl"
        build(self.path)

    def tearDown(self):
        self.tmp.cleanup()

    def test_clean_chain_passes(self):
        ok, idx, reason = ledger.verify(self.path)
        self.assertTrue(ok, reason)
        self.assertIsNone(idx)

    def test_tampered_payload_hash_located(self):
        entries = ledger.read_entries(self.path)
        entries[7]["payload_hash"] = "f" * 64
        rewrite(self.path, entries)
        ok, idx, reason = ledger.verify(self.path)
        self.assertFalse(ok)
        self.assertEqual(idx, 7, reason)

    def test_deleted_entry_located(self):
        entries = ledger.read_entries(self.path)
        del entries[5]
        rewrite(self.path, entries)
        ok, idx, reason = ledger.verify(self.path)
        self.assertFalse(ok)
        self.assertEqual(idx, 5, reason)

    def test_reordered_entries_located(self):
        entries = ledger.read_entries(self.path)
        entries[3], entries[4] = entries[4], entries[3]
        rewrite(self.path, entries)
        ok, idx, reason = ledger.verify(self.path)
        self.assertFalse(ok)
        self.assertEqual(idx, 3, reason)

    def test_edited_timestamp_located(self):
        entries = ledger.read_entries(self.path)
        entries[9]["ts"] = "2026-12-11T09:00:00+00:00"
        rewrite(self.path, entries)
        ok, idx, reason = ledger.verify(self.path)
        self.assertFalse(ok)
        self.assertEqual(idx, 9, reason)

    def test_smart_attacker_rehashing_one_entry_still_caught(self):
        # Attacker edits entry 7 AND recomputes its entry_hash correctly.
        # The next entry's prev_hash still points at the old hash.
        entries = ledger.read_entries(self.path)
        entries[7]["payload_hash"] = "f" * 64
        entries[7]["entry_hash"] = ledger.entry_hash(entries[7])
        rewrite(self.path, entries)
        ok, idx, reason = ledger.verify(self.path)
        self.assertFalse(ok)
        self.assertEqual(idx, 8, reason)

    def test_cli_roundtrip(self):
        cli = Path(__file__).parent / "ledger.py"
        f = str(Path(self.tmp.name) / "cli.jsonl")
        r = subprocess.run([sys.executable, str(cli), "--file", f, "append",
                            "--actor", "planner", "--action", "handoff",
                            "--payload", "task #42 to worker"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = subprocess.run([sys.executable, str(cli), "--file", f, "verify"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("PASS", r.stdout)
        r = subprocess.run([sys.executable, str(cli), "--file", f, "show"],
                           capture_output=True, text=True)
        self.assertIn("planner", r.stdout)
        r = subprocess.run([sys.executable, str(cli), "--file", f, "export",
                            "--format", "report"], capture_output=True, text=True)
        self.assertIn("entries: 1", r.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
