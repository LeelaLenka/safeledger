"""Configuration. Every secret comes from the environment, never from code."""
import base64
import os
import secrets


class Config:
    def __init__(self, **overrides):
        self.DATABASE = overrides.get("DATABASE", os.environ.get("SAFELEDGER_DB", "safeledger.db"))
        self.LOG_FILE = overrides.get("LOG_FILE", os.environ.get("SAFELEDGER_LOG", "logs/access.log"))
        self.JWT_SECRET = overrides.get("JWT_SECRET") or os.environ.get("SAFELEDGER_JWT_SECRET")
        key_b64 = overrides.get("FIELD_KEY") or os.environ.get("SAFELEDGER_FIELD_KEY")
        self.TESTING = overrides.get("TESTING", False)
        if not self.JWT_SECRET or not key_b64:
            if not self.TESTING:
                # Fail closed: refuse to start with a missing secret instead of using a default one.
                raise RuntimeError(
                    "Set SAFELEDGER_JWT_SECRET and SAFELEDGER_FIELD_KEY. "
                    "Run: python -m tools.make_keys"
                )
            self.JWT_SECRET = self.JWT_SECRET or secrets.token_urlsafe(48)
            key_b64 = key_b64 or base64.b64encode(secrets.token_bytes(32)).decode()
        self.FIELD_KEY = base64.b64decode(key_b64)
        if len(self.FIELD_KEY) != 32 or len(self.JWT_SECRET) < 32:
            raise RuntimeError("FIELD_KEY must be 32 bytes and JWT_SECRET at least 32 characters")
        self.TOKEN_MINUTES = 15
        self.MAX_FAILED_LOGINS = 5
        self.LOCKOUT_MINUTES = 15
        self.MAX_TRANSFER_CENTS = 1_000_000  # 10,000.00 per transfer
        self.LOGIN_RATE = (10, 60)           # 10 login attempts per IP per 60 s
        self.GLOBAL_RATE = (120, 60)         # 120 requests per IP per 60 s
        self.MAX_CONTENT_LENGTH = 16 * 1024
