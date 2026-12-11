#!/usr/bin/env python3
"""Real measurements: 1,000 simulated agent actions, timings, tamper checks.

Writes experiment-results.json next to this script and prints everything.
Simulated actions are deterministic (fixed seed) so anyone can rerun and
compare hashes; timings will differ by machine, and that is the point of
reporting the machine alongside the numbers.
"""
import json
import platform
import random
import shutil
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import ledger

HERE = Path(__file__).parent
N = 1000
ACTORS = ["planner", "worker-a", "worker-b", "reviewer", "publisher"]
ACTIONS = ["tool_call", "handoff", "decision", "file_write", "api_request",
           "retry", "escalation"]


def main():
    rng = random.Random(20261211)
    path = HERE / "experiment-ledger.jsonl"
    if path.exists():
        path.unlink()

    t0 = time.perf_counter()
    for i in range(N):
        ledger.append_entry(
            path,
            actor=rng.choice(ACTORS),
            action=rng.choice(ACTIONS),
            payload=f"simulated action {i}: " + "x" * rng.randint(0, 200),
            ts=f"2026-12-11T{i // 3600:02d}:{(i // 60) % 60:02d}:{i % 60:02d}+00:00",
        )
    append_s = time.perf_counter() - t0

    t0 = time.perf_counter()
    ok, _, reason = ledger.verify(path)
    verify_s = time.perf_counter() - t0

    size = path.stat().st_size
    results = {
        "machine": platform.platform(),
        "python": platform.python_version(),
        "entries": N,
        "append_total_s": round(append_s, 4),
        "append_per_entry_ms": round(append_s / N * 1000, 3),
        "verify_total_s": round(verify_s, 4),
        "file_bytes": size,
        "bytes_per_entry": round(size / N, 1),
        "clean_verify": reason,
        "tamper": {},
    }
    print(f"entries={N} append={append_s:.3f}s ({append_s / N * 1000:.2f} ms/entry) "
          f"verify={verify_s:.3f}s file={size} bytes ({size / N:.1f} bytes/entry)")
    print(f"clean chain: {reason}")
    assert ok

    def attack(name, mutate):
        copy = HERE / f"tampered-{name}.jsonl"
        shutil.copy(path, copy)
        entries = ledger.read_entries(copy)
        mutate(entries)
        copy.write_text("".join(json.dumps(e, sort_keys=True) + "\n"
                                for e in entries), encoding="utf-8")
        ok2, idx, why = ledger.verify(copy)
        results["tamper"][name] = {"detected": not ok2, "first_bad_index": idx,
                                   "reason": why}
        print(f"attack {name}: detected={not ok2} first_bad_index={idx} :: {why}")
        copy.unlink()

    attack("edit_payload_at_500",
           lambda e: e[500].__setitem__("payload_hash", "f" * 64))
    attack("delete_500", lambda e: e.__delitem__(500))
    def swap(e):
        e[500], e[501] = e[501], e[500]
    attack("swap_500_501", swap)
    attack("backdate_500",
           lambda e: e[500].__setitem__("ts", "2026-12-10T00:00:00+00:00"))
    def rehash(e):
        e[500]["payload_hash"] = "f" * 64
        e[500]["entry_hash"] = ledger.entry_hash(e[500])
    attack("edit_and_rehash_500", rehash)

    out = HERE / "experiment-results.json"
    out.write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n",
                   encoding="utf-8")
    print(f"wrote {out.name}")


if __name__ == "__main__":
    main()
