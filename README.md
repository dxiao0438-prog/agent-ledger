# Agent Ledger

I run a small fleet of AI agents that hand work to each other all day. When
something goes wrong, the first question is always the same: which step
actually happened, and did anyone quietly edit the record afterwards? Plain
log files can't answer that. Anyone with file access can rewrite a line and
nobody can tell.

This is the smallest thing I could build that answers it. Every agent action
— a tool call, a handoff, a decision — gets one line in a JSONL file. Each
line contains the SHA-256 hash of the previous line, so the entries form a
chain. Edit a line, delete one, swap two, backdate a timestamp: verification
fails and points at the first broken entry. Even an attacker who edits an
entry *and* correctly recomputes its hash gets caught one entry later,
because the next line still points at the old hash.

Payloads are hashed, not stored. The ledger proves what was recorded without
becoming a second copy of your data. (Keep the payloads somewhere else if you
want to re-check them later — and note that a hash of a short, guessable
payload can be brute-forced, so don't hash secrets directly.)

## Run it

Python 3, standard library only, nothing to install.

```bash
python3 ledger.py --file actions.jsonl append \
  --actor planner --action handoff --payload "task #42 to worker-a"
python3 ledger.py --file actions.jsonl verify
python3 ledger.py --file actions.jsonl show -n 5
python3 ledger.py --file actions.jsonl export --format report
```

`verify` exits 0 on a clean chain and 1 on a broken one, printing the first
bad position and why it broke.

## What I measured

`experiment.py` generates 1,000 simulated agent actions (fixed seed, so the
chain is reproducible) and attacks the result five ways. On my Linux VM
(Python 3.12.3):

- Appending 1,000 entries: 6.30 s total, about 6.3 ms per entry. That number
  is mostly file open/write/close on a slow VM disk, not hashing — my first
  version re-read the whole file on every append and took 8.96 s before I
  switched to reading only the tail line.
- Verifying all 1,000 entries: 0.018 s.
- File size: 338,395 bytes, about 338 bytes per entry.
- All five attacks detected and located: editing a payload hash at entry
  500, deleting entry 500, swapping entries 500/501, backdating entry 500,
  and the edit-and-rehash attack (caught at entry 501).

`python3 test_ledger.py` runs the same checks as unit tests: 7 tests, all
passing.

## What this does not do

Be clear-eyed about the limits, because they are the interesting part:

- **It detects tampering; it does not prevent a full rewrite.** Whoever
  controls the file can regenerate the entire chain from genesis with edited
  history, and it will verify cleanly. The fix is anchoring the head hash
  somewhere the writer cannot reach — a second machine, a public timestamp,
  an append-only store. That is the next piece I am building.
- **Truncating the tail is invisible** without that same external anchor.
  Deleting the last 50 entries leaves a shorter, perfectly valid chain.
- **Timestamps are self-reported.** The chain proves order, not wall-clock
  truth. An agent can lie about when it acted; it just can't change the lie
  later without breaking the chain.
- **No identity.** `actor` is a string anyone can write. Signing entries
  with per-agent keys is the obvious next step.
- **Single writer.** There is no file locking; two processes appending at
  once can interleave badly.

None of that makes the chain useless. It turns "the log says so" into "the
log says so, and here is proof nobody edited it since" — which is exactly
the argument I kept losing before I built it.
