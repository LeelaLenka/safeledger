"""Tamper-evident audit log (OWASP A08 integrity, A09 logging).

Each entry stores the SHA-256 of the previous entry, like a small blockchain.
Editing or deleting any past entry breaks every hash after it, which verify() detects.
"""
import hashlib
import json
import time


def _digest(prev_hash, ts, actor, action, detail):
    payload = json.dumps([prev_hash, ts, actor, action, detail], separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


def record(db, actor: str, action: str, detail: dict):
    row = db.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
    prev = row["hash"] if row else "0" * 64
    ts = round(time.time(), 6)
    detail_s = json.dumps(detail, sort_keys=True)
    h = _digest(prev, ts, actor, action, detail_s)
    db.execute(
        "INSERT INTO audit (ts, actor, action, detail, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?)",
        (ts, actor, action, detail_s, prev, h),
    )


def verify(db):
    """Return (ok, first_bad_id)."""
    prev = "0" * 64
    for r in db.execute("SELECT * FROM audit ORDER BY id"):
        if r["prev_hash"] != prev or _digest(prev, r["ts"], r["actor"], r["action"], r["detail"]) != r["hash"]:
            return False, r["id"]
        prev = r["hash"]
    return True, None
