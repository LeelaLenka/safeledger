"""Cross-cutting defences: rate limiting, security headers, structured access logs."""
import json
import os
import threading
import time
from collections import defaultdict, deque

from flask import current_app, g, jsonify, request


class RateLimiter:
    """Sliding-window limiter kept in memory (one process). Protects availability (the 'A' in CIA)."""

    def __init__(self):
        self._hits = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key, limit, window):
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            while q and now - q[0] > window:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            return True


def client_ip():
    # Behind a real proxy you would trust X-Forwarded-For only from that proxy.
    return request.remote_addr or "unknown"


def before_request():
    g.start = time.monotonic()
    g.log_user = None
    cfg = current_app.config["SL"]
    ip = client_ip()
    limiter = current_app.extensions["rate_limiter"]
    if not limiter.allow(("global", ip), *cfg.GLOBAL_RATE):
        return jsonify(error="too many requests"), 429
    if request.path == "/auth/login" and not limiter.allow(("login", ip), *cfg.LOGIN_RATE):
        return jsonify(error="too many login attempts, slow down"), 429
    # JSON-only API: tokens travel in the Authorization header, never in cookies,
    # so a forged cross-site form cannot act as the user (CSRF).
    if request.method in ("POST", "PUT", "PATCH", "DELETE") and not request.is_json:
        return jsonify(error="content type must be application/json"), 415
    return None


def after_request(resp):
    resp.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    resp.headers.pop("Server", None)
    _log(resp.status_code)
    return resp


def _log(status):
    """One JSON line per request. Never logs passwords, tokens or request bodies."""
    cfg = current_app.config["SL"]
    entry = {
        "ts": round(time.time(), 3),
        "ip": client_ip(),
        "method": request.method,
        "path": request.path,
        "status": status,
        "user": g.get("log_user"),
        "ms": round((time.monotonic() - g.get("start", time.monotonic())) * 1000, 1),
    }
    os.makedirs(os.path.dirname(cfg.LOG_FILE) or ".", exist_ok=True)
    with open(cfg.LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")
