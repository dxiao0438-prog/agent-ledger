# Agent Ledger v3

Hash-chained, per-agent-signed JSONL ledger for AI agent actions
(v1: hash chain; v2: HMAC signatures + external head-hash anchors),
now safe for several agent processes writing at once and for a writer
being killed mid-append. Python standard library only.

## What v3 adds

- **Locked appends.** `append_entry` takes an exclusive `fcntl.flock`
  on `<ledger>.lock` for the whole read-tail → sign → write sequence,
  so concurrent writers cannot fork `seq`/`prev_hash`.
- **Fsynced writes.** Each entry is one `write()`, flushed and
  `os.fsync`-ed before the lock is released.
- **Torn-tail recovery.** `recover` quarantines a torn final line to
  `<ledger>.torn` (bytes preserved, never deleted) and truncates to
  the last complete line. It refuses to repair corruption anywhere
  else, and refuses to recover below the entry count an anchor log
  already committed to.

## Honest limits

- The lock is advisory and POSIX-only: it coordinates writers that use
  this tool on one machine. A writer ignoring the lock, or writers on
  different hosts sharing a filesystem, can still fork the chain.
- Recovery can hide a deliberate tail truncation if no anchor
  committed to those entries first. Anchor before you need it.
- HMAC is still symmetric (no Ed25519 in the standard library), and
  timestamps are still self-reported. See v2 notes.
- This guarantees the ledger file stays verifiable; it does not make
  the agent's external side effects exactly-once.

## Run

```bash
python3 ledger3.py keygen --actors planner,coder
python3 ledger3.py append --actor planner --action plan --payload "..."
python3 ledger3.py anchor
python3 ledger3.py verify
python3 ledger3.py recover   # after a crash mid-append
python3 -m unittest test_ledger3
python3 experiment.py        # concurrency / torn-tail / kill -9 counts
```
