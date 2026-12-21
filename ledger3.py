#!/usr/bin/env python3
"""Agent ledger v3: v2 signatures/anchors + locked, fsynced, crash-recoverable appends.

Builds on v1 (hash-chained JSONL, payloads hashed not stored) and closes
the two holes v1 admitted to:

1. No identity. In v1, `actor` was a string anyone could write. In v2
   every entry carries `sig`, an HMAC-SHA256 over the entry hash made
   with that actor's own key. Writing someone else's name now requires
   their key.

2. Full rewrite / tail truncation. In v1, whoever controlled the file
   could regenerate the whole chain from genesis, or delete the last
   50 entries, and verification passed. In v2 you periodically `anchor`
   the head: the entry count and head hash go into a separate anchor
   log. Verification against the latest anchor catches a rewritten
   history and a shortened tail.

Honest limits, up front:

- HMAC is symmetric. Python's standard library has no Ed25519, and this
  tool refuses third-party dependencies, so v2 uses HMAC-SHA256. That
  means the verifier must hold every agent's secret to check signatures,
  and anyone holding a key can forge that agent's entries. This proves
  "someone with planner's key wrote this", not public non-repudiation.
  Ed25519 (public verify key, private sign key) is the real fix and
  needs a dependency or a wallet.
- An anchor only works if the anchor log lives somewhere the ledger
  writer cannot rewrite: a second machine, append-only storage, a
  public timestamp. Anchoring to a file in the same directory proves
  nothing against someone who controls both files, and the experiment
  demonstrates exactly that.
- Entries appended after the latest anchor are unanchored. Until the
  next anchor, the tail can still be truncated back to the anchored
  head. Anchor cadence is the exposure window.
- Timestamps are still self-reported.
- Locking is advisory (fcntl.flock, POSIX only): it coordinates writers
  that use this tool on one machine. It does not stop a writer that
  ignores the lock, NFS/multi-host writers, or anyone editing the file.
- Recovery only quarantines a torn FINAL line. Corruption anywhere else
  is reported, never silently repaired. Quarantining a torn tail can
  hide a deliberate tail truncation unless an anchor committed to those
  entries first; recovery therefore refuses to drop below the anchored
  entry count when an anchor log is supplied.
"""
import argparse
import contextlib
import fcntl
import os
import hashlib
import hmac
import json
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64
CORE_FIELDS = ("seq", "ts", "actor", "action", "payload_hash", "prev_hash")
ANCHOR_FIELDS = ("anchored_seq", "entries", "head_hash", "anchored_at",
                 "prev_anchor_hash")


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def entry_hash(entry: dict) -> str:
    return sha256_hex(canonical({k: entry[k] for k in CORE_FIELDS}))


def sign(key_hex: str, entry_hash_hex: str) -> str:
    return hmac.new(bytes.fromhex(key_hex),
                    bytes.fromhex(entry_hash_hex),
                    hashlib.sha256).hexdigest()


def read_jsonl(path: Path):
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    return rows


def last_entry(path: Path):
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


def load_keys(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def keygen(path: Path, actors) -> dict:
    keys = {a: secrets.token_hex(32) for a in actors}
    path.write_text(json.dumps(keys, indent=2) + "\n", encoding="utf-8")
    return keys


def append_entry(path: Path, keys: dict, actor: str, action: str,
                 payload: str, ts: str = None,
                 sign_with: str = None) -> dict:
    """Append one signed entry. sign_with overrides the signing key's
    owner; it exists so tests can simulate impersonation."""
    with _locked(path):
        return _append_locked(path, keys, actor, action, payload, ts, sign_with)


@contextlib.contextmanager
def _locked(path: Path):
    lock_path = path.with_suffix(path.suffix + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def _append_locked(path, keys, actor, action, payload, ts=None, sign_with=None):
    last = last_entry(path)
    entry = {
        "seq": last["seq"] + 1 if last else 0,
        "ts": ts or datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "actor": actor,
        "action": action,
        "payload_hash": sha256_hex(payload.encode("utf-8")),
        "prev_hash": last["entry_hash"] if last else GENESIS,
    }
    entry["entry_hash"] = entry_hash(entry)
    signer = sign_with or actor
    entry["sig"] = sign(keys[signer], entry["entry_hash"])
    line = json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n"
    with path.open("a", encoding="utf-8") as fh:
        fh.write(line)
        fh.flush()
        os.fsync(fh.fileno())
    return entry


def recover_torn_tail(path: Path, anchor_path: Path = None) -> dict:
    """Quarantine a torn final line; refuse anything else.

    A torn tail is a final line that is unparseable or missing its
    newline while every earlier line parses. The torn bytes are moved
    to <ledger>.torn (never deleted) and the ledger is truncated to
    the last complete line, then fsynced.
    """
    raw = path.read_bytes() if path.exists() else b""
    if not raw:
        return {"recovered": False, "reason": "empty ledger", "entries": 0}
    lines = raw.split(b"\n")
    complete = lines[:-1] if raw.endswith(b"\n") else lines[:-1]
    tail = b"" if raw.endswith(b"\n") else lines[-1]
    good = 0
    for i, line in enumerate(complete):
        try:
            json.loads(line)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return {"recovered": False,
                    "reason": f"line {i} is corrupt and is not the final line; refusing to repair",
                    "entries": good}
        good += 1
    torn = tail
    if not torn and complete:
        try:
            json.loads(complete[-1])
        except Exception:
            torn = complete[-1]
            good -= 1
            complete = complete[:-1]
    if not torn:
        return {"recovered": False, "reason": "no torn tail", "entries": good}
    if anchor_path is not None and anchor_path.exists():
        anchors = read_jsonl(anchor_path)
        if anchors and good < anchors[-1]["entries"]:
            return {"recovered": False,
                    "reason": (f"refusing: recovery would leave {good} entries, "
                               f"below the anchored {anchors[-1]['entries']}"),
                    "entries": good}
    torn_path = path.with_suffix(path.suffix + ".torn")
    with torn_path.open("ab") as fh:
        fh.write(torn + b"\n")
        fh.flush(); os.fsync(fh.fileno())
    keep = b"".join(line + b"\n" for line in complete)
    with path.open("r+b") as fh:
        fh.truncate(len(keep))
        fh.flush(); os.fsync(fh.fileno())
    return {"recovered": True, "torn_bytes": len(torn),
            "quarantined_to": str(torn_path), "entries": good}


def anchor(ledger_path: Path, anchor_path: Path, ts: str = None) -> dict:
    """Record the current head in the anchor log. In real use the anchor
    log must live outside the ledger writer's reach."""
    entries = read_jsonl(ledger_path)
    if not entries:
        raise ValueError("cannot anchor an empty ledger")
    anchors = read_jsonl(anchor_path)
    rec = {
        "anchored_seq": entries[-1]["seq"],
        "entries": len(entries),
        "head_hash": entries[-1]["entry_hash"],
        "anchored_at": ts or datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "prev_anchor_hash": anchors[-1]["anchor_hash"] if anchors else GENESIS,
    }
    rec["anchor_hash"] = sha256_hex(canonical(rec))
    with anchor_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, sort_keys=True) + "\n")
    return rec


def verify(path: Path, keys: dict = None, anchor_path: Path = None):
    """Return (ok, first_bad_index_or_None, reason).

    Checks, in order: chain structure and hashes, per-agent signatures
    (if keys given), anchor-log chain and head agreement (if given).
    """
    try:
        entries = read_jsonl(path)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        return False, None, f"unparseable line (torn tail? run recover): {exc}"
    prev = GENESIS
    for i, e in enumerate(entries):
        if set(e) != set(CORE_FIELDS) | {"entry_hash", "sig"}:
            return False, i, f"seq {i}: unexpected fields {sorted(e)}"
        if e["seq"] != i:
            return False, i, (f"position {i}: seq is {e['seq']}, expected {i} "
                              "(deletion or reorder)")
        if e["prev_hash"] != prev:
            return False, i, f"seq {i}: prev_hash does not match previous entry_hash (broken link)"
        if entry_hash(e) != e["entry_hash"]:
            return False, i, f"seq {i}: entry_hash mismatch (contents edited after the fact)"
        if keys is not None:
            if e["actor"] not in keys:
                return False, i, f"seq {i}: unknown actor {e['actor']!r} (no key on file)"
            expected = sign(keys[e["actor"]], e["entry_hash"])
            if not hmac.compare_digest(expected, e["sig"]):
                return False, i, (f"seq {i}: signature does not match actor "
                                  f"{e['actor']!r} (impersonation or rewritten entry)")
        prev = e["entry_hash"]

    notes = [f"{len(entries)} entries", f"head {prev[:16]}..."]
    if keys is not None:
        notes.append("signatures checked")
    if anchor_path is not None:
        try:
            anchors = read_jsonl(anchor_path)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            return False, None, f"anchor log unparseable: {exc}"
        if not anchors:
            return False, None, "anchor log is empty (nothing anchored yet)"
        prev_a = GENESIS
        for j, a in enumerate(anchors):
            if set(a) != set(ANCHOR_FIELDS) | {"anchor_hash"}:
                return False, None, f"anchor {j}: unexpected fields {sorted(a)}"
            if a["prev_anchor_hash"] != prev_a:
                return False, None, f"anchor {j}: prev_anchor_hash mismatch (anchor log edited)"
            body = {k: a[k] for k in ANCHOR_FIELDS}
            if sha256_hex(canonical(body)) != a["anchor_hash"]:
                return False, None, f"anchor {j}: anchor_hash mismatch (anchor record edited)"
            prev_a = a["anchor_hash"]
        latest = anchors[-1]
        if len(entries) < latest["entries"]:
            return False, len(entries), (
                f"tail truncated: ledger has {len(entries)} entries, "
                f"latest anchor committed to {latest['entries']}")
        anchored_entry = entries[latest["anchored_seq"]]
        if anchored_entry["entry_hash"] != latest["head_hash"]:
            return False, latest["anchored_seq"], (
                f"history rewritten: entry {latest['anchored_seq']} hash "
                f"{anchored_entry['entry_hash'][:16]}... does not match "
                f"anchored head {latest['head_hash'][:16]}...")
        unanchored = len(entries) - latest["entries"]
        notes.append(f"anchored through seq {latest['anchored_seq']}")
        notes.append(f"{unanchored} unanchored tail entries" if unanchored
                     else "no unanchored tail")
    return True, None, "ok: " + ", ".join(notes)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="ledger3", description=__doc__.splitlines()[0])
    p.add_argument("--file", default="ledger.jsonl", help="ledger JSONL path")
    p.add_argument("--keys", default="keys.json", help="per-agent keys JSON path")
    p.add_argument("--anchor-file", default="anchors.jsonl", help="anchor log path")
    sub = p.add_subparsers(dest="cmd", required=True)

    k = sub.add_parser("keygen", help="generate one HMAC key per actor")
    k.add_argument("--actors", required=True, help="comma-separated actor names")

    a = sub.add_parser("append", help="record one signed agent action")
    a.add_argument("--actor", required=True)
    a.add_argument("--action", required=True)
    a.add_argument("--payload", required=True, help="hashed, not stored raw")
    a.add_argument("--ts", default=None)

    sub.add_parser("recover", help="quarantine a torn final line")
    sub.add_parser("anchor", help="anchor current head into the anchor log")

    v = sub.add_parser("verify", help="check chain, signatures, and anchor")
    v.add_argument("--no-keys", action="store_true", help="skip signature checks")
    v.add_argument("--no-anchor", action="store_true", help="skip anchor checks")

    s = sub.add_parser("show", help="print entries, optionally the last N")
    s.add_argument("-n", type=int, default=0)

    args = p.parse_args(argv)
    path, keys_path, anchor_path = Path(args.file), Path(args.keys), Path(args.anchor_file)

    if args.cmd == "keygen":
        actors = [x.strip() for x in args.actors.split(",") if x.strip()]
        keygen(keys_path, actors)
        print(f"wrote {keys_path} with keys for {', '.join(actors)}")
        print("keep this file secret: anyone holding a key can sign as that agent")
        return 0
    if args.cmd == "append":
        e = append_entry(path, load_keys(keys_path), args.actor, args.action,
                         args.payload, args.ts)
        print(f"appended seq={e['seq']} actor={e['actor']} hash={e['entry_hash'][:16]}...")
        return 0
    if args.cmd == "recover":
        r = recover_torn_tail(path, anchor_path if anchor_path.exists() else None)
        print(("RECOVERED " if r["recovered"] else "NO-OP ") + json.dumps(r, sort_keys=True))
        return 0 if r["recovered"] or r["reason"] == "no torn tail" else 1
    if args.cmd == "anchor":
        rec = anchor(path, anchor_path)
        print(f"anchored seq={rec['anchored_seq']} entries={rec['entries']} "
              f"head={rec['head_hash'][:16]}... -> {anchor_path}")
        return 0
    if args.cmd == "verify":
        keys = None if args.no_keys else load_keys(keys_path)
        ok, _, reason = verify(path, keys,
                               None if args.no_anchor else anchor_path)
        print(("PASS " if ok else "FAIL ") + reason)
        return 0 if ok else 1
    if args.cmd == "show":
        entries = read_jsonl(path)
        for e in (entries[-args.n:] if args.n else entries):
            print(f"{e['seq']:>5}  {e['ts']}  {e['actor']:<16} {e['action']:<20} "
                  f"hash={e['entry_hash'][:12]}.. sig={e['sig'][:12]}..")
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
