"""Authorization: deciding WHAT an authenticated user may do (OWASP A01).

Least privilege: customers see only their own accounts; support staff can look up a
customer with the phone number masked but cannot move money; only admins can check
the audit log.
"""
from functools import wraps

from flask import g, jsonify

from .db import get_db

ROLE_PERMISSIONS = {
    "customer": {"account:read_own", "transfer:create_own", "assistant:use"},
    "support": {"user:read_masked"},
    "admin": {"user:read_masked", "audit:verify"},
}


def can(role, permission):
    return permission in ROLE_PERMISSIONS.get(role, set())


def require(permission):
    def deco(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if not can(g.user["role"], permission):
                return jsonify(error="forbidden"), 403
            return view(*args, **kwargs)
        return wrapper
    return deco


def owned_account(account_id, user_id):
    """Object-level check against IDOR. Returns the row only if the caller owns it."""
    return get_db().execute(
        "SELECT * FROM accounts WHERE id = ? AND user_id = ?", (account_id, user_id)
    ).fetchone()
