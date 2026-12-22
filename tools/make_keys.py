"""Print fresh secrets to put in your environment (never commit them)."""
import base64
import secrets

print(f"export SAFELEDGER_JWT_SECRET={secrets.token_urlsafe(48)}")
print(f"export SAFELEDGER_FIELD_KEY={base64.b64encode(secrets.token_bytes(32)).decode()}")
