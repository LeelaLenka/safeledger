"""Field-level encryption for personal data at rest (OWASP A02: Cryptographic Failures).

AES-256-GCM gives confidentiality and integrity: a changed ciphertext fails to decrypt.
The user's id is bound in as associated data, so a ciphertext copied onto another
user's row also fails to decrypt.
"""
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt_field(key: bytes, plaintext: str, owner_id: int) -> bytes:
    nonce = os.urandom(12)  # a fresh random nonce for every encryption
    return nonce + AESGCM(key).encrypt(nonce, plaintext.encode(), str(owner_id).encode())


def decrypt_field(key: bytes, blob: bytes, owner_id: int) -> str:
    nonce, ct = blob[:12], blob[12:]
    return AESGCM(key).decrypt(nonce, ct, str(owner_id).encode()).decode()


def mask_phone(phone: str) -> str:
    digits = [c for c in phone if c.isdigit()]
    return "*" * max(len(digits) - 2, 0) + "".join(digits[-2:])
