"""Business endpoints. Each one states its authorization rule in its decorators."""
import time

from flask import Blueprint, current_app, g, jsonify, request

from . import audit
from .auth import login_required
from .authz import owned_account, require
from .crypto import decrypt_field, mask_phone
from .db import get_db

bp = Blueprint("api", __name__)


@bp.get("/health")
def health():
    return jsonify(status="ok")


@bp.get("/accounts/<int:account_id>")
@login_required
@require("account:read_own")
def get_account(account_id):
    acct = owned_account(account_id, g.user["id"])
    if not acct:
        # 404, not 403: the caller cannot tell "exists but not yours" from "does not exist".
        return jsonify(error="not found"), 404
    return jsonify(account_id=acct["id"], balance_cents=acct["balance_cents"])


@bp.post("/transfers")
@login_required
@require("transfer:create_own")
def create_transfer():
    cfg = current_app.config["SL"]
    data = request.get_json(silent=True) or {}
    src, dst, amount = data.get("from_account"), data.get("to_account"), data.get("amount_cents")
    memo = data.get("memo", "")
    # Strict types: "100", 1.5, true and negative numbers are all rejected (insecure design, A04).
    if not all(type(v) is int for v in (src, dst, amount)):
        return jsonify(error="from_account, to_account and amount_cents must be integers"), 400
    if not isinstance(memo, str) or len(memo) > 140:
        return jsonify(error="memo must be text of at most 140 characters"), 400
    if amount <= 0 or amount > cfg.MAX_TRANSFER_CENTS:
        return jsonify(error="amount out of range"), 400
    if src == dst:
        return jsonify(error="cannot transfer to the same account"), 400
    db = get_db()
    # BEGIN IMMEDIATE takes the write lock first, so two parallel transfers cannot
    # both read the old balance and overspend it (race condition).
    db.execute("BEGIN IMMEDIATE")
    try:
        acct = owned_account(src, g.user["id"])
        target = db.execute("SELECT id FROM accounts WHERE id = ?", (dst,)).fetchone()
        if not acct or not target:
            db.execute("ROLLBACK")
            return jsonify(error="not found"), 404
        if acct["balance_cents"] < amount:
            db.execute("ROLLBACK")
            return jsonify(error="insufficient funds"), 409
        db.execute("UPDATE accounts SET balance_cents = balance_cents - ? WHERE id = ?", (amount, src))
        db.execute("UPDATE accounts SET balance_cents = balance_cents + ? WHERE id = ?", (amount, dst))
        tid = db.execute(
            "INSERT INTO transfers (from_account, to_account, amount_cents, memo, created_at) VALUES (?, ?, ?, ?, ?)",
            (src, dst, amount, memo, time.time()),
        ).lastrowid
        audit.record(db, g.user["username"], "transfer",
                     {"transfer_id": tid, "from": src, "to": dst, "amount_cents": amount})
        db.execute("COMMIT")
    except Exception:
        db.execute("ROLLBACK")
        raise
    return jsonify(transfer_id=tid), 201


def transfers_for(account_id, limit=20):
    rows = get_db().execute(
        "SELECT id, from_account, to_account, amount_cents, memo, created_at FROM transfers "
        "WHERE from_account = ? OR to_account = ? ORDER BY id DESC LIMIT ?",
        (account_id, account_id, limit),
    )
    return [dict(r) for r in rows]


@bp.get("/accounts/<int:account_id>/transfers")
@login_required
@require("account:read_own")
def list_transfers(account_id):
    if not owned_account(account_id, g.user["id"]):
        return jsonify(error="not found"), 404
    # Returned as JSON, never as HTML, so a memo like <script> is data, not code (XSS).
    return jsonify(transfers=transfers_for(account_id))


@bp.get("/support/users/<int:user_id>")
@login_required
@require("user:read_masked")
def support_lookup(user_id):
    row = get_db().execute("SELECT id, username, phone_enc FROM users WHERE id = ?", (user_id,)).fetchone()
    if not row:
        return jsonify(error="not found"), 404
    phone = decrypt_field(current_app.config["SL"].FIELD_KEY, row["phone_enc"], row["id"])
    audit.record(get_db(), g.user["username"], "support_lookup", {"user_id": user_id})
    return jsonify(user_id=row["id"], username=row["username"], phone=mask_phone(phone))


@bp.get("/admin/audit/verify")
@login_required
@require("audit:verify")
def verify_audit():
    ok, bad = audit.verify(get_db())
    return jsonify(intact=ok, first_tampered_entry=bad)
