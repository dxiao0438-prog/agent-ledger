#!/usr/bin/env python3
"""Unit tests for ledger2: signatures, anchors, and the attacks from v1's
honest-boundaries list. Run: python3 test_ledger2.py"""
import json
import shutil
import tempfile
import unittest
from pathlib import Path

import ledger2

ACTORS = ["planner", "worker-a", "reviewer"]


def demo_keys():
    # Deterministic demo keys for tests only. Real keys come from keygen.
    return {a: ledger2.sha256_hex(f"demo-key-{a}".encode()) for a in ACTORS}


class Ledger2Test(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.ledger = self.dir / "ledger.jsonl"
        self.anchors = self.dir / "anchors.jsonl"
        self.keys = demo_keys()
        for i in range(20):
            ledger2.append_entry(self.ledger, self.keys, ACTORS[i % 3],
                                 "tool_call", f"payload {i}",
                                 ts=f"2026-12-12T00:00:{i:02d}+00:00")

    def tearDown(self):
        shutil.rmtree(self.dir)

    def rewrite_from(self, start, sign=True):
        """Attacker edits entry `start` and recomputes the chain after it."""
        entries = ledger2.read_jsonl(self.ledger)
        entries[start]["payload_hash"] = "f" * 64
        prev = entries[start - 1]["entry_hash"] if start else ledger2.GENESIS
        for e in entries[start:]:
            e["prev_hash"] = prev
            e["entry_hash"] = ledger2.entry_hash(e)
            if sign:
                e["sig"] = ledger2.sign(self.keys[e["actor"]], e["entry_hash"])
            prev = e["entry_hash"]
        self.ledger.write_text(
            "".join(json.dumps(e, sort_keys=True) + "\n" for e in entries),
            encoding="utf-8")
        return entries

    def test_clean_chain_with_signatures(self):
        ok, _, reason = ledger2.verify(self.ledger, self.keys)
        self.assertTrue(ok, reason)

    def test_impersonation_wrong_key(self):
        ledger2.append_entry(self.ledger, self.keys, "planner", "decision",
                             "approve everything", sign_with="worker-a")
        ok, idx, reason = ledger2.verify(self.ledger, self.keys)
        self.assertFalse(ok)
        self.assertEqual(idx, 20)
        self.assertIn("signature", reason)

    def test_unknown_actor(self):
        keys = dict(self.keys)
        keys["ghost"] = ledger2.sha256_hex(b"ghost")
        ledger2.append_entry(self.ledger, keys, "ghost", "decision", "boo")
        ok, idx, reason = ledger2.verify(self.ledger, self.keys)
        self.assertFalse(ok)
        self.assertEqual(idx, 20)
        self.assertIn("unknown actor", reason)

    def test_stolen_key_impersonation_passes(self):
        # Honest boundary: whoever holds planner's key IS planner to v2.
        ledger2.append_entry(self.ledger, self.keys, "planner", "decision",
                             "signed with the real key")
        ok, _, reason = ledger2.verify(self.ledger, self.keys)
        self.assertTrue(ok, reason)

    def test_full_rewrite_without_keys_caught_by_signature(self):
        ledger2.anchor(self.ledger, self.anchors)
        self.rewrite_from(10, sign=False)
        ok, idx, reason = ledger2.verify(self.ledger, self.keys, self.anchors)
        self.assertFalse(ok)
        self.assertEqual(idx, 10)
        self.assertIn("signature", reason)

    def test_full_rewrite_with_all_keys_caught_by_anchor(self):
        ledger2.anchor(self.ledger, self.anchors)
        self.rewrite_from(10, sign=True)
        # Without the anchor, the rewritten chain is perfect.
        ok, _, _ = ledger2.verify(self.ledger, self.keys)
        self.assertTrue(ok)
        ok, idx, reason = ledger2.verify(self.ledger, self.keys, self.anchors)
        self.assertFalse(ok)
        self.assertEqual(idx, 19)
        self.assertIn("rewritten", reason)

    def test_tail_truncation_caught_by_anchor(self):
        ledger2.anchor(self.ledger, self.anchors)
        entries = ledger2.read_jsonl(self.ledger)[:15]
        self.ledger.write_text(
            "".join(json.dumps(e, sort_keys=True) + "\n" for e in entries),
            encoding="utf-8")
        ok, _, _ = ledger2.verify(self.ledger, self.keys)
        self.assertTrue(ok)  # shorter chain is internally valid: the v1 hole
        ok, _, reason = ledger2.verify(self.ledger, self.keys, self.anchors)
        self.assertFalse(ok)
        self.assertIn("truncated", reason)

    def test_unanchored_tail_reported_then_anchored(self):
        ledger2.anchor(self.ledger, self.anchors)
        for i in range(3):
            ledger2.append_entry(self.ledger, self.keys, "planner",
                                 "tool_call", f"extra {i}")
        ok, _, reason = ledger2.verify(self.ledger, self.keys, self.anchors)
        self.assertTrue(ok, reason)
        self.assertIn("3 unanchored", reason)
        ledger2.anchor(self.ledger, self.anchors)
        ok, _, reason = ledger2.verify(self.ledger, self.keys, self.anchors)
        self.assertTrue(ok, reason)
        self.assertIn("no unanchored tail", reason)

    def test_anchor_record_edit_caught(self):
        ledger2.anchor(self.ledger, self.anchors)
        anchors = ledger2.read_jsonl(self.anchors)
        anchors[0]["head_hash"] = "f" * 64
        self.anchors.write_text(json.dumps(anchors[0], sort_keys=True) + "\n",
                                encoding="utf-8")
        ok, _, reason = ledger2.verify(self.ledger, self.keys, self.anchors)
        self.assertFalse(ok)
        self.assertIn("anchor_hash mismatch", reason)

    def test_both_files_rewritten_passes(self):
        # Honest boundary: an anchor the writer can also rewrite is no anchor.
        ledger2.anchor(self.ledger, self.anchors)
        entries = self.rewrite_from(10, sign=True)
        anchors = ledger2.read_jsonl(self.anchors)
        anchors[0]["head_hash"] = entries[-1]["entry_hash"]
        body = {k: anchors[0][k] for k in ledger2.ANCHOR_FIELDS}
        anchors[0]["anchor_hash"] = ledger2.sha256_hex(ledger2.canonical(body))
        self.anchors.write_text(json.dumps(anchors[0], sort_keys=True) + "\n",
                                encoding="utf-8")
        ok, _, reason = ledger2.verify(self.ledger, self.keys, self.anchors)
        self.assertTrue(ok, reason)

    def test_v1_attacks_still_caught(self):
        entries = ledger2.read_jsonl(self.ledger)
        entries[5]["payload_hash"] = "f" * 64
        self.ledger.write_text(
            "".join(json.dumps(e, sort_keys=True) + "\n" for e in entries),
            encoding="utf-8")
        ok, idx, _ = ledger2.verify(self.ledger, self.keys)
        self.assertFalse(ok)
        self.assertEqual(idx, 5)


if __name__ == "__main__":
    unittest.main(verbosity=2)
