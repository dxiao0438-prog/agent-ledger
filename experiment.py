#!/usr/bin/env python3
"""v3 experiment: concurrent writers (v2 unlocked vs v3 locked),
torn-tail truncation sweep, and kill -9 mid-append trials.
Deterministic where possible; concurrency/kill outcomes are counted,
not assumed. Writes experiment-results.json."""
import importlib.util, json, multiprocessing as mp, os, signal
import statistics, subprocess, sys, tempfile, time
from pathlib import Path

HERE = Path(__file__).parent
V2 = HERE.parent / "agent-ledger-v2" / "ledger2.py"
sys.path.insert(0, str(HERE))
import ledger3 as L3
spec = importlib.util.spec_from_file_location("ledger2", V2)
L2 = importlib.util.module_from_spec(spec); spec.loader.exec_module(L2)
KEYS = {"planner": "11" * 32, "coder": "22" * 32, "reviewer": "33" * 32,
        "deployer": "44" * 32}
ACTORS = list(KEYS) * 2  # 8 writers

def worker(mod_name, path, actor, n):
    mod = L2 if mod_name == "v2" else L3
    for i in range(n):
        mod.append_entry(Path(path), KEYS, actor, "act", f"{actor}-{i}")

def concurrent(mod_name, writers=8, per=125):
    with tempfile.TemporaryDirectory(dir=HERE) as d:
        p = Path(d) / "l.jsonl"
        t0 = time.perf_counter()
        ps = [mp.Process(target=worker, args=(mod_name, str(p), ACTORS[i], per))
              for i in range(writers)]
        [x.start() for x in ps]; [x.join() for x in ps]
        secs = time.perf_counter() - t0
        mod = L2 if mod_name == "v2" else L3
        try:
            rows = mod.read_jsonl(p); parseable = len(rows)
            seqs = [r["seq"] for r in rows]
            dup = len(seqs) - len(set(seqs))
        except Exception as e:
            parseable, dup = -1, -1
        ok, bad, reason = mod.verify(p, KEYS)
        return {"writers": writers, "per_writer": per,
                "expected": writers * per, "parseable_lines": parseable,
                "duplicate_seqs": dup, "verify_ok": ok,
                "first_bad": bad, "reason": reason, "seconds": round(secs, 2)}

def torn_sweep():
    """Cut a 100-entry ledger inside its final line at 10 offsets."""
    out = []
    with tempfile.TemporaryDirectory(dir=HERE) as d:
        src = Path(d) / "src.jsonl"
        for i in range(100):
            L3.append_entry(src, KEYS, "planner", "act", str(i))
        raw = src.read_bytes()
        last_start = raw.rfind(b"\n", 0, len(raw) - 1) + 1
        last_len = len(raw) - last_start
        for frac in (0.1, 0.3, 0.5, 0.7, 0.9):
            p = Path(d) / f"t{frac}.jsonl"
            p.write_bytes(raw[:last_start + int(last_len * frac)])
            ok_before, _, _ = L3.verify(p, KEYS)
            r = L3.recover_torn_tail(p)
            ok_after, _, reason = L3.verify(p, KEYS)
            out.append({"cut_at_frac_of_last_line": frac,
                        "verify_before": ok_before,
                        "recovered": r["recovered"],
                        "entries_kept": r["entries"],
                        "torn_bytes": r.get("torn_bytes"),
                        "verify_after": ok_after})
    return out

def kill_trials(trials=20):
    """Spawn a writer appending in a tight loop, SIGKILL it, then
    classify the file: clean / torn tail recoverable / other damage."""
    code = ("import sys; sys.path.insert(0, %r); import ledger3 as L;"
            "from pathlib import Path; K={'planner':'11'*32};"
            "i=0\nwhile True:\n L.append_entry(Path(sys.argv[1]),K,'planner','act',str(i)); i+=1"
            ) % str(HERE)
    counts = {"clean": 0, "torn_recoverable": 0, "other_damage": 0}
    kept = []
    with tempfile.TemporaryDirectory(dir=HERE) as d:
        for t in range(trials):
            p = Path(d) / f"k{t}.jsonl"
            proc = subprocess.Popen([sys.executable, "-c", code, str(p)])
            for _ in range(200):  # wait for first entry to land
                if p.exists() and p.stat().st_size > 0: break
                time.sleep(0.05)
            time.sleep(0.5 + 0.25 * (t % 5))
            proc.send_signal(signal.SIGKILL); proc.wait()
            ok, _, _ = L3.verify(p, {"planner": KEYS["planner"]})
            if ok:
                counts["clean"] += 1
                kept.append(len(L3.read_jsonl(p))); continue
            r = L3.recover_torn_tail(p)
            ok2, _, _ = L3.verify(p, {"planner": KEYS["planner"]})
            if r["recovered"] and ok2:
                counts["torn_recoverable"] += 1; kept.append(r["entries"])
            else:
                counts["other_damage"] += 1
    return {"trials": trials, **counts,
            "entries_kept_min": min(kept) if kept else None,
            "entries_kept_max": max(kept) if kept else None}

def append_cost(reps=3, n=300):
    """Single-writer append cost, v2 (no lock/fsync) vs v3, median."""
    res = {}
    for name, mod in (("v2", L2), ("v3", L3)):
        times = []
        for _ in range(reps):
            with tempfile.TemporaryDirectory(dir=HERE) as d:
                p = Path(d) / "l.jsonl"; t0 = time.perf_counter()
                for i in range(n):
                    mod.append_entry(p, KEYS, "planner", "act", str(i))
                times.append((time.perf_counter() - t0) / n * 1000)
        res[name + "_ms_per_append_median"] = round(statistics.median(times), 3)
    return res

if __name__ == "__main__":
    print("start",flush=True)
    results = {
        "concurrent_v2_unlocked": [concurrent("v2",per=100) for _ in range(2)],
        "concurrent_v3_locked": [concurrent("v3",per=100) for _ in range(2)],
        "torn_sweep": torn_sweep(),
        "kill9": kill_trials(10),
        "append_cost": append_cost(reps=2,n=200),
    }
    (HERE / "experiment-results.json").write_text(
        json.dumps(results, indent=2) + "\n")
    print(json.dumps(results, indent=2))
