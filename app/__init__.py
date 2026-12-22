"""SafeLedger: a small wallet API built to show secure-by-design web development."""
from flask import Flask, jsonify

from . import security
from .config import Config
from .db import close_db, init_db


def create_app(**overrides):
    cfg = Config(**overrides)
    app = Flask(__name__)
    app.config["SL"] = cfg
    app.config["MAX_CONTENT_LENGTH"] = cfg.MAX_CONTENT_LENGTH
    app.config["PROPAGATE_EXCEPTIONS"] = False
    app.extensions["rate_limiter"] = security.RateLimiter()  # one limiter per app instance
    init_db(cfg.DATABASE)

    from .assistant import bp as assistant_bp
    from .auth import bp as auth_bp
    from .routes import bp as api_bp
    app.register_blueprint(auth_bp)
    app.register_blueprint(api_bp)
    app.register_blueprint(assistant_bp)

    app.before_request(security.before_request)
    app.after_request(security.after_request)
    app.teardown_appcontext(close_db)

    # Errors never leak stack traces or SQL to the client (security misconfiguration, A05).
    @app.errorhandler(404)
    def _nf(_e):
        return jsonify(error="not found"), 404

    @app.errorhandler(405)
    def _na(_e):
        return jsonify(error="method not allowed"), 405

    @app.errorhandler(413)
    def _big(_e):
        return jsonify(error="request too large"), 413

    @app.errorhandler(Exception)
    def _err(e):
        app.logger.exception("unhandled error")
        return jsonify(error="internal error"), 500

    return app
