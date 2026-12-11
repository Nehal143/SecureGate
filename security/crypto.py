"""Encryption and keyed hashing helpers (secrets are never stored in plaintext)."""
import base64
import hashlib
import hmac

from cryptography.fernet import Fernet, InvalidToken
from flask import current_app


def _key_material():
    return current_app.config["TOTP_ENCRYPTION_KEY"].encode("utf-8")


def _fernet():
    key = base64.urlsafe_b64encode(hashlib.sha256(_key_material()).digest())
    return Fernet(key)


def encrypt_text(plain):
    """Encrypt a short secret (e.g. a TOTP seed) for storage."""
    return _fernet().encrypt(plain.encode("utf-8")).decode("utf-8")


def decrypt_text(token):
    try:
        return _fernet().decrypt(token.encode("utf-8")).decode("utf-8")
    except (InvalidToken, ValueError):
        return None


def keyed_hash(value):
    """HMAC-SHA256 of a high-entropy value (recovery codes). Not reversible."""
    return hmac.new(_key_material(), value.encode("utf-8"), hashlib.sha256).hexdigest()


def sha256_hex(value):
    """Plain SHA-256 for high-entropy random tokens (password reset links)."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()
