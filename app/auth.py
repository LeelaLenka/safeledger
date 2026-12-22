"""Authentication: proving WHO you are (OWASP A07)."""
import time
import uuid
from functools import wraps

import bcrypt
import jwt
from flask import Blueprint, current_app, g, jsonify, request

from . import audit
from .crypto import encrypt_field
from .db import get_db

bp = Blueprint("auth", __name__, url_prefix="/auth")

COMMON_PASSWORDS = {"password1234", "123456789012", "qwertyuiop12", "iloveyou1234", "passwordpassword"}
# Compared against when the username does not exist, so a wrong username and a wrong
# password take the same time and reveal nothing (no user enumeration).
_DUMMY_HASH = bcrypt.hashpw(b"not-a-real-password", bcrypt.gensalt(rounds=12))


def _bad_password(pw, username):
    if len(pw) < 12 or len(pw) > 128:
        return "password must be 12 to 128 characters"
    if pw.lower() in COMMON_PASSWORDS or username.lower() in pw.lower():
        return "password is too easy to guess"
    return None


@bp.post("/register")
def register():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))
    phone = str(data.get("phone", "")).strip()
    # Only these fields are read. A client-sent "role": "admin" is ignored (mass assignment).
    if not (3 <= len(username) <= 32 and username.replace("_", "").isalnum()):
        return jsonify(error="username must be 3-32 letters, digits or _"), 400
    if not phone.replace("+", "").replace(" ", "").isdigit() or len(phone) > 20:
        return jsonify(error="invalid phone number"), 400
    problem = _bad_password(password, username)
    if problem:
        return jsonify(error=problem), 400
    db = get_db()
    pw_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12))
    try:
        db.execute("BEGIN IMMEDIATE")
        cur = db.execute("INSERT INTO users (username, pw_hash) VALUES (?, ?)", (username, pw_hash))
        uid = cur.lastrowid
        db.execute("UPDATE users SET phone_enc = ? WHERE id = ?",
                   (encrypt_field(current_app.config["SL"].FIELD_KEY, phone, uid), uid))
        acct = db.execute("INSERT INTO accounts (user_id, balance_cents) VALUES (?, 0)", (uid,)).lastrowid
        audit.record(db, username, "register", {"user_id": uid, "account_id": acct})
        db.execute("COMMIT")
    except Exception:
        db.execute("ROLLBACK")
        return jsonify(error="registration failed"), 400
    return jsonify(user_id=uid, account_id=acct), 201


@bp.post("/login")
def login():
    cfg = current_app.config["SL"]
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", ""))[:64]
    password = str(data.get("password", ""))[:128]
    g.log_user = username or None
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    now = time.time()
    if user and user["locked_until"] > now:
        bcrypt.checkpw(password.encode(), _DUMMY_HASH)
        return jsonify(error="invalid username or password"), 401
    ok = bcrypt.checkpw(password.encode(), user["pw_hash"] if user else _DUMMY_HASH) and user is not None
    if not ok:
        if user:
            fails = user["failed_logins"] + 1
            locked = now + cfg.LOCKOUT_MINUTES * 60 if fails >= cfg.MAX_FAILED_LOGINS else 0
            db.execute("UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?",
                       (0 if locked else fails, locked, user["id"]))
            if locked:
                audit.record(db, username, "account_locked", {"user_id": user["id"]})
        # Same message whether the user exists or not.
        return jsonify(error="invalid username or password"), 401
    db.execute("UPDATE users SET failed_logins = 0, locked_until = 0 WHERE id = ?", (user["id"],))
    token = jwt.encode(
        {"sub": str(user["id"]), "role": user["role"], "jti": uuid.uuid4().hex,
         "iat": int(now), "exp": int(now + cfg.TOKEN_MINUTES * 60)},
        cfg.JWT_SECRET, algorithm="HS256",
    )
    audit.record(db, username, "login", {"user_id": user["id"]})
    return jsonify(token=token, expires_in=cfg.TOKEN_MINUTES * 60)


@bp.post("/logout")
def logout():
    claims = _decode_or_none()
    if claims:
        get_db().execute("INSERT OR IGNORE INTO revoked_tokens (jti, expires) VALUES (?, ?)",
                         (claims["jti"], claims["exp"]))
    return jsonify(ok=True)


def _decode_or_none():
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return None
    try:
        # algorithms is pinned: a token signed with "none" or another algorithm is rejected.
        claims = jwt.decode(header[7:], current_app.config["SL"].JWT_SECRET, algorithms=["HS256"],
                            options={"require": ["exp", "sub", "jti"]})
    except jwt.PyJWTError:
        return None
    if get_db().execute("SELECT 1 FROM revoked_tokens WHERE jti = ?", (claims["jti"],)).fetchone():
        return None
    return claims


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        claims = _decode_or_none()
        if not claims:
            return jsonify(error="authentication required"), 401
        user = get_db().execute("SELECT id, username, role FROM users WHERE id = ?",
                                (int(claims["sub"]),)).fetchone()
        if not user:
            return jsonify(error="authentication required"), 401
        # The role is read from the database, not trusted from the token,
        # so a demoted user loses rights at once.
        g.user = user
        g.log_user = user["username"]
        return view(*args, **kwargs)
    return wrapper
