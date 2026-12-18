# Agent Ledger v2: signatures and anchors

v1 hash-chained every agent action into a JSONL file and caught five
kinds of tampering. It also admitted, in writing, to two holes it could
not close:

1. **No identity.** `actor` was a string anyone could write.
2. **Full rewrite and tail truncation.** Whoever controlled the file
   could regenerate the whole chain from genesis, or delete the last
   50 entries, and verification passed with a smile.

v2 closes both, and is honest about what "closes" means.

## What changed

**Per-agent signatures.** Every entry now carries `sig`, an HMAC-SHA256
over the entry hash, made with that actor's own key. Appending as
`planner` requires planner's key. An unknown actor, or a signature made
with the wrong agent's key, fails verification at that exact entry.

**External head-hash anchors.** `anchor` writes the entry count and head
hash into a separate anchor log (itself hash-chained). Verification
against the latest anchor catches a rewritten history (head hash no
longer matches the anchored commitment) and a truncated tail (entry
count no longer matches). Entries appended after the latest anchor are
reported as an unanchored tail, so you always know your exposure window.

The signature is not part of the entry hash, so v2 chains hash-identical
to v1: the same 1,000 simulated actions produce the same head hash,
`684c7d0b8ae75689...`, in both versions.

## Run it

Python 3, standard library only, nothing to install.

```bash
python3 ledger2.py --keys keys.json keygen --actors planner,worker-a,reviewer
python3 ledger2.py --file actions.jsonl --keys keys.json append \
  --actor planner --action handoff --payload "task #42 to worker-a"
python3 ledger2.py --file actions.jsonl --anchor-file anchors.jsonl anchor
python3 ledger2.py --file actions.jsonl --keys keys.json \
  --anchor-file anchors.jsonl verify
```

Keep `keys.json` secret, and put `anchors.jsonl` somewhere the ledger
writer cannot reach. Those two sentences are the whole security model.

## What I measured

`experiment.py` replays v1's exact workload (same seed, same 1,000
simulated actions, 5 actors), signs every entry, anchors the head, then
attacks it. Linux VM, Python 3.12.3. Demo keys are derived from actor
names for reproducibility; they are not secrets.

| Measurement | v1 | v2 |
|---|---|---|
| Bytes per entry | 338.4 | 413.4 (the 75-byte `sig` field, exactly) |
| Anchor record | none | 335 bytes, one per anchor |
| 1,000 HMAC signatures | n/a | 0.028 s total |
| Unit tests | 7 | 11, all passing |

Append wall-clock on this VM is dominated by per-entry file
open/write/close on a noisy disk (26.2 s for 1,000 entries in the
recorded run, against 6.30 s for v1 on a quieter day); signing itself
is 0.028 s of that. I am not going to pretend the difference is crypto.

Attack results (full output in `experiment-output.txt`, machine-readable
in `experiment-results.json`):

| Attack | Detected? | Caught by |
|---|---|---|
| Rewrite from entry 500, no keys | Yes, at 500 | Signature mismatch |
| Rewrite from 500, all keys, no anchor check | **No** | Nothing: the v1 hole, still open without an anchor |
| Rewrite from 500, all keys, with anchor | Yes, at 999 | Anchored head hash mismatch |
| Delete last 50, no anchor check | **No** | Nothing: a shorter valid chain |
| Delete last 50, with anchor | Yes | Anchored count 1,000 vs 950 present |
| Append as planner, signed with worker-a's key | Yes, at 1000 | Signature mismatch |
| Append as unknown actor `ghost` | Yes, at 1000 | No key on file |
| Append as planner with planner's stolen key | **No** | Key custody is identity here |
| Rewrite ledger, lazily edit anchor record | Yes | Anchor hash mismatch |
| Rewrite ledger and anchor log properly | **No** | An anchor the writer can rewrite is no anchor |

## What this does not do

- **HMAC is not Ed25519.** Python's standard library has no Ed25519 and
  this tool takes no dependencies, so signatures are symmetric: the
  verifier must hold every agent's secret, and anyone holding a key can
  forge that agent's entries. It proves "someone with planner's key
  wrote this", not public non-repudiation. Real asymmetric signing is
  the next step and needs a dependency or a wallet.
- **The anchor must actually be external.** A second machine,
  append-only storage, a public timestamp. The experiment's anchor is a
  separate local file simulating that; rewriting both files properly
  passes verification, and the test suite asserts that failure on
  purpose so nobody mistakes the simulation for the real thing.
- **Anchor cadence is the exposure window.** Between anchors, the tail
  can be truncated back to the anchored head. Verify reports the
  unanchored count so the window is never invisible.
- **Signatures prove who recorded, not that it happened.** A signed,
  anchored entry about a fake action verifies perfectly. Tie entries to
  checkable evidence (a transaction hash, a file hash) if that matters.
- Timestamps are still self-reported. Single writer, no file locking.

## v1 files

`ledger.py` and `test_ledger.py` are the original v1 hash-chained ledger
(7 tests), kept for comparison. `experiment.py` now runs the v2 experiment
described above.
