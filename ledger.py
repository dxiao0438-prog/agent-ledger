#!/usr/bin/env python3
"""Append-only hash-chained ledger for AI agent actions.

Every action an agent takes (a tool call, a handoff, a decision) gets one
line in a JSONL file. Each line carries the hash of the previous line, so
editing, deleting, or reordering history breaks the chain at a findable
spot. Standard library only.

Honest limit: a hash chain on one machine detects tampering, it does not
prevent a full rewrite. Whoever controls the file can recompute the whole
chain from genesis. Anchoring the head hash somewhere the writer cannot
reach (a second machine, a public timestamp) is what closes that hole.
"""
import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64
FIELDS = ("seq", "ts", "actor", "action", "payload_hash", "prev_hash")


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def entry_hash(entry: dict) -> str:
    return sha256_hex(canonical({k: entry[k] for k in FIELDS}))


def read_entries(path: Path):
    if not path.exists():
        return []
    entries = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            entries.append(json.loads(line))
    return entries


def last_entry(path: Path):
    """Read only the tail of the file; append stays O(1) as the chain grows."""
    if not path.exists() or path.stat().st_size == 0:
        return None
    with path.open("rb") as fh:
        fh.seek(0, 2)
        pos = fh.tell() - 1
        while pos > 0:
            fh.seek(pos - 1)
            if fh.read(1) == b"\n":
                break
            pos -= 1
        fh.seek(pos)
        return json.loads(fh.read().decode("utf-8"))


def append_entry(path: Path, actor: str, action: str, payload: str,
                 ts: str = None) -> dict:
    last = last_entry(path)
    prev = last["entry_hash"] if last else GENESIS
    entry = {
        "seq": last["seq"] + 1 if last else 0,
        "ts": ts or datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "actor": actor,
        "action": action,
        "payload_hash": sha256_hex(payload.encode("utf-8")),
        "prev_hash": prev,
    }
    entry["entry_hash"] = entry_hash(entry)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")
    return entry


def verify(path: Path):
    """Return (ok, first_bad_index_or_None, reason)."""
    try:
        entries = read_entries(path)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        return False, None, f"unparseable line: {exc}"
    prev = GENESIS
    for i, e in enumerate(entries):
        if set(e) != set(FIELDS) | {"entry_hash"}:
            return False, i, f"seq {i}: unexpected fields {sorted(e)}"
        if e["seq"] != i:
            return False, i, f"position {i}: seq is {e['seq']}, expected {i} (deletion or reorder)"
        if e["prev_hash"] != prev:
            return False, i, f"seq {i}: prev_hash does not match previous entry_hash (broken link)"
        if entry_hash(e) != e["entry_hash"]:
            return False, i, f"seq {i}: entry_hash mismatch (contents edited after the fact)"
        prev = e["entry_hash"]
    return True, None, f"ok: {len(entries)} entries, head {prev[:16]}..."


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="ledger", description=__doc__.splitlines()[0])
    p.add_argument("--file", default="ledger.jsonl", help="ledger JSONL path")
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("append", help="record one agent action")
    a.add_argument("--actor", required=True)
    a.add_argument("--action", required=True)
    a.add_argument("--payload", required=True, help="hashed, not stored raw")
    a.add_argument("--ts", default=None, help="ISO timestamp override (testing)")

    sub.add_parser("verify", help="check the whole chain")

    s = sub.add_parser("show", help="print entries, optionally the last N")
    s.add_argument("-n", type=int, default=0)

    x = sub.add_parser("export", help="export as jsonl or a readable report")
    x.add_argument("--format", choices=("jsonl", "report"), default="report")
    x.add_argument("--out", default=None)

    args = p.parse_args(argv)
    path = Path(args.file)

    if args.cmd == "append":
        e = append_entry(path, args.actor, args.action, args.payload, args.ts)
        print(f"appended seq={e['seq']} entry_hash={e['entry_hash'][:16]}...")
        return 0

    if args.cmd == "verify":
        ok, idx, reason = verify(path)
        print(("PASS " if ok else "FAIL ") + reason)
        return 0 if ok else 1

    entries = read_entries(path)
    if args.cmd == "show":
        rows = entries[-args.n:] if args.n else entries
        for e in rows:
            print(f"{e['seq']:>5}  {e['ts']}  {e['actor']:<16} {e['action']:<20} "
                  f"payload={e['payload_hash'][:12]}.. hash={e['entry_hash'][:12]}..")
        return 0

    if args.cmd == "export":
        if args.format == "jsonl":
            text = "".join(json.dumps(e, sort_keys=True, ensure_ascii=False) + "\n"
                           for e in entries)
        else:
            ok, _, reason = verify(path)
            lines = [f"# Agent action ledger report",
                     f"entries: {len(entries)}",
                     f"integrity: {reason}", ""]
            for e in entries:
                lines.append(f"- seq {e['seq']} | {e['ts']} | {e['actor']} | "
                             f"{e['action']} | payload {e['payload_hash'][:12]}.. | "
                             f"hash {e['entry_hash'][:12]}..")
            text = "\n".join(lines) + "\n"
        if args.out:
            Path(args.out).write_text(text, encoding="utf-8")
            print(f"wrote {args.out} ({len(text.encode('utf-8'))} bytes)")
        else:
            sys.stdout.write(text)
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
