import json, multiprocessing as mp, tempfile, unittest
from pathlib import Path
import ledger3 as L

KEYS = {"planner": "11" * 32, "coder": "22" * 32}

def worker(path, actor, n):
    for i in range(n):
        L.append_entry(Path(path), KEYS, actor, "act", f"{actor}-{i}")

class T(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory(); self.p = Path(self.d.name) / "l.jsonl"
    def tearDown(self): self.d.cleanup()
    def fill(self, n=10):
        for i in range(n): L.append_entry(self.p, KEYS, "planner", "act", str(i))
    def test_append_verify(self):
        self.fill(); ok, _, r = L.verify(self.p, KEYS); self.assertTrue(ok, r)
    def test_concurrent_writers_no_fork(self):
        ps = [mp.Process(target=worker, args=(str(self.p), a, 50))
              for a in ("planner", "coder") * 4]
        [p.start() for p in ps]; [p.join() for p in ps]
        rows = L.read_jsonl(self.p)
        self.assertEqual(len(rows), 400)
        self.assertEqual([r["seq"] for r in rows], list(range(400)))
        ok, _, r = L.verify(self.p, KEYS); self.assertTrue(ok, r)
    def test_torn_tail_recovered_and_quarantined(self):
        self.fill(); raw = self.p.read_bytes()
        self.p.write_bytes(raw[:-40])  # cut inside final line
        ok, _, _ = L.verify(self.p, KEYS); self.assertFalse(ok)
        r = L.recover_torn_tail(self.p)
        self.assertTrue(r["recovered"]); self.assertEqual(r["entries"], 9)
        self.assertTrue(Path(str(self.p) + ".torn").exists())
        ok, _, reason = L.verify(self.p, KEYS); self.assertTrue(ok, reason)
    def test_mid_corruption_refused(self):
        self.fill(); lines = self.p.read_bytes().split(b"\n")
        lines[3] = b"{broken"; self.p.write_bytes(b"\n".join(lines))
        r = L.recover_torn_tail(self.p)
        self.assertFalse(r["recovered"]); self.assertIn("not the final line", r["reason"])
    def test_recovery_refuses_below_anchor(self):
        self.fill(); a = Path(self.d.name) / "a.jsonl"; L.anchor(self.p, a)
        self.p.write_bytes(self.p.read_bytes()[:-40])
        r = L.recover_torn_tail(self.p, a)
        self.assertFalse(r["recovered"]); self.assertIn("below the anchored", r["reason"])
    def test_clean_ledger_noop(self):
        self.fill(); r = L.recover_torn_tail(self.p)
        self.assertFalse(r["recovered"]); self.assertEqual(r["reason"], "no torn tail")
    def test_append_after_recovery_continues_chain(self):
        self.fill(); self.p.write_bytes(self.p.read_bytes()[:-40])
        L.recover_torn_tail(self.p)
        e = L.append_entry(self.p, KEYS, "coder", "act", "back")
        self.assertEqual(e["seq"], 9)
        ok, _, r = L.verify(self.p, KEYS); self.assertTrue(ok, r)

if __name__ == "__main__": unittest.main()
