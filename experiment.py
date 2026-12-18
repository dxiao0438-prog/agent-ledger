#!/usr/bin/env python3
"""Real measurements for v2: same 1,000 simulated actions as v1 (same seed,
same actors/actions/payloads), now signed per agent and anchored, then
attacked the ways v1 admitted it could not stop.

Demo keys are derived deterministically from actor names so the run is
reproducible. They are not secrets and must never be used for real logs;
real keys come from `ledger2.py keygen`.
"""
import json
import platform
import random
import shutil
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import ledger2

HERE = Path(__file__).parent
N = 1000
ACTORS = ["planner", "worker-a", "worker-b", "reviewer", "publisher"]
ACTIONS = ["tool_call", "handoff", "decision", "file_write", "api_request",
           "retry", "escalation"]
KEYS = {a: ledger2.sha256_hex(f"demo-key-{a}".encode()) for a in ACTORS}


def write_entries(path, entries):
    path.write_text("".join(json.dumps(e, sort_keys=True) + "\n"
                            for e in entries), encoding="utf-8")


def main():
    rng = random.Random(20261211)  # same seed as v1
    path = HERE / "experiment-ledger.jsonl"
    anchors = HERE / "experiment-anchors.jsonl"
    for f in (path, anchors):
        if f.exists():
            f.unlink()

    t0 = time.perf_counter()
    for i in range(N):
        ledger2.append_entry(
            path, KEYS,
            actor=rng.choice(ACTORS),
            action=rng.choice(ACTIONS),
            payload=f"simulated action {i}: " + "x" * rng.randint(0, 200),
            ts=f"2026-12-11T{i // 3600:02d}:{(i // 60) % 60:02d}:{i % 60:02d}+00:00",
        )
    append_s = time.perf_counter() - t0

    rec = ledger2.anchor(path, anchors, ts="2026-12-12T00:00:00+00:00")

    t0 = time.perf_counter()
    ok, _, reason = ledger2.verify(path, KEYS, anchors)
    verify_s = time.perf_counter() - t0
    assert ok, reason

    # This VM's disk timing is noisy, so also measure the pure crypto cost
    # and take the best of 5 verify runs.
    t0 = time.perf_counter()
    for _ in range(N):
        ledger2.sign(KEYS["planner"], "ab" * 32)
    sign_1000_s = time.perf_counter() - t0
    verify_runs = []
    for _ in range(5):
        t0 = time.perf_counter()
        ledger2.verify(path, KEYS, anchors)
        verify_runs.append(time.perf_counter() - t0)
    verify_best_s = min(verify_runs)
    print(f"1000 HMAC signs alone: {sign_1000_s:.4f}s; "
          f"verify best-of-5: {verify_best_s:.4f}s "
          f"(runs: {[round(x, 3) for x in verify_runs]})")

    size = path.stat().st_size
    anchor_size = anchors.stat().st_size
    results = {
        "machine": platform.platform(),
        "python": platform.python_version(),
        "entries": N,
        "append_total_s": round(append_s, 4),
        "append_per_entry_ms": round(append_s / N * 1000, 3),
        "verify_signed_anchored_s": round(verify_s, 4),
        "verify_best_of_5_s": round(verify_best_s, 4),
        "sign_1000_hmac_s": round(sign_1000_s, 4),
        "file_bytes": size,
        "bytes_per_entry": round(size / N, 1),
        "v1_bytes_per_entry": 338.4,
        "anchor_file_bytes": anchor_size,
        "head_hash_prefix": rec["head_hash"][:16],
        "clean_verify": reason,
        "attacks": {},
    }
    print(f"entries={N} append={append_s:.3f}s ({append_s / N * 1000:.2f} ms/entry) "
          f"verify(signed+anchored)={verify_s:.3f}s file={size} bytes "
          f"({size / N:.1f} bytes/entry, v1 was 338.4) anchor={anchor_size} bytes")
    print(f"clean chain: {reason}")

    def attack(name, mutate, use_anchor=True):
        copy = HERE / f"tampered-{name}.jsonl"
        acopy = HERE / f"tampered-{name}-anchors.jsonl"
        shutil.copy(path, copy)
        shutil.copy(anchors, acopy)
        mutate(copy, acopy)
        ok2, idx, why = ledger2.verify(copy, KEYS, acopy if use_anchor else None)
        results["attacks"][name] = {"detected": not ok2,
                                    "first_bad_index": idx, "reason": why}
        print(f"attack {name}: detected={not ok2} first_bad_index={idx} :: {why}")
        copy.unlink()
        acopy.unlink()
        return ok2

    def rewrite(start, sign):
        def mutate(copy, acopy):
            entries = ledger2.read_jsonl(copy)
            entries[start]["payload_hash"] = "f" * 64
            prev = entries[start - 1]["entry_hash"]
            for e in entries[start:]:
                e["prev_hash"] = prev
                e["entry_hash"] = ledger2.entry_hash(e)
                if sign:
                    e["sig"] = ledger2.sign(KEYS[e["actor"]], e["entry_hash"])
                prev = e["entry_hash"]
            write_entries(copy, entries)
        return mutate

    # 1. Full rewrite from entry 500, attacker has no keys.
    attack("full_rewrite_no_keys", rewrite(500, sign=False))
    # 2. Full rewrite, attacker has every key: only the anchor can catch it.
    attack("full_rewrite_all_keys_no_anchor", rewrite(500, sign=True),
           use_anchor=False)
    attack("full_rewrite_all_keys_with_anchor", rewrite(500, sign=True))
    # 3. Tail truncation: delete the last 50 entries.
    attack("truncate_last_50_no_anchor",
           lambda c, a: write_entries(c, ledger2.read_jsonl(c)[:950]),
           use_anchor=False)
    attack("truncate_last_50_with_anchor",
           lambda c, a: write_entries(c, ledger2.read_jsonl(c)[:950]))
    # 4. Impersonation: append as planner, signed with worker-a's key.
    def impersonate(copy, acopy):
        ledger2.append_entry(copy, KEYS, "planner", "decision",
                             "approve everything", sign_with="worker-a")
    attack("impersonate_planner_wrong_key", impersonate)
    # 5. Unknown actor with a self-made key.
    def ghost(copy, acopy):
        keys = dict(KEYS)
        keys["ghost"] = ledger2.sha256_hex(b"ghost")
        ledger2.append_entry(copy, keys, "ghost", "decision", "boo")
    attack("unknown_actor_ghost", ghost)
    # 6. Stolen key: append as planner with planner's real key.
    def stolen(copy, acopy):
        ledger2.append_entry(copy, KEYS, "planner", "decision",
                             "signed with the stolen key")
    attack("stolen_planner_key", stolen)
    # 7. Edit the anchor record to match a rewritten ledger, lazily.
    def lazy_anchor(copy, acopy):
        rewrite(500, sign=True)(copy, acopy)
        rows = ledger2.read_jsonl(acopy)
        rows[0]["head_hash"] = ledger2.read_jsonl(copy)[-1]["entry_hash"]
        write_entries(acopy, rows)
    attack("rewrite_plus_lazy_anchor_edit", lazy_anchor)
    # 8. Rewrite both files properly: the honest failure.
    def both(copy, acopy):
        rewrite(500, sign=True)(copy, acopy)
        rows = ledger2.read_jsonl(acopy)
        rows[0]["head_hash"] = ledger2.read_jsonl(copy)[-1]["entry_hash"]
        body = {k: rows[0][k] for k in ledger2.ANCHOR_FIELDS}
        rows[0]["anchor_hash"] = ledger2.sha256_hex(ledger2.canonical(body))
        write_entries(acopy, rows)
    attack("rewrite_ledger_and_anchor_both", both)
    # 9. Legit extension after anchoring, then re-anchor.
    copy = HERE / "tampered-extension.jsonl"
    acopy = HERE / "tampered-extension-anchors.jsonl"
    shutil.copy(path, copy)
    shutil.copy(anchors, acopy)
    for i in range(10):
        ledger2.append_entry(copy, KEYS, "planner", "tool_call", f"extra {i}")
    ok3, _, why3 = ledger2.verify(copy, KEYS, acopy)
    ledger2.anchor(copy, acopy, ts="2026-12-12T01:00:00+00:00")
    ok4, _, why4 = ledger2.verify(copy, KEYS, acopy)
    results["attacks"]["extend_10_then_reanchor"] = {
        "detected": False, "before_reanchor": why3, "after_reanchor": why4}
    print(f"extend 10 after anchor: ok={ok3} :: {why3}")
    print(f"after re-anchor: ok={ok4} :: {why4}")
    copy.unlink()
    acopy.unlink()

    out = HERE / "experiment-results.json"
    out.write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n",
                   encoding="utf-8")
    print(f"wrote {out.name}")


if __name__ == "__main__":
    main()
