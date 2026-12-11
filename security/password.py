"""Password hashing and policy validation."""
import hashlib
import re

from werkzeug.security import check_password_hash, generate_password_hash

MIN_LENGTH = 12
MAX_LENGTH = 128

_HASH_METHOD = "scrypt" if hasattr(hashlib, "scrypt") else "pbkdf2:sha256:600000"

COMMON_PASSWORDS = {
    "password1234", "password12345", "passw0rd1234", "qwertyuiop12", "1q2w3e4r5t6y",
    "123456789012", "iloveyou1234", "welcome12345", "letmein12345", "administrator",
}
WEAK_FRAGMENTS = ("password", "passw0rd", "qwerty", "123456", "letmein", "welcome", "iloveyou")

_dummy_hash = None


def hash_password(raw):
    """Salted, slow hash (scrypt via Werkzeug; PBKDF2-SHA256 if scrypt is unavailable)."""
    return generate_password_hash(raw, method=_HASH_METHOD)


def verify_password(stored_hash, raw):
    try:
        return check_password_hash(stored_hash, raw)
    except (ValueError, TypeError):
        return False


def burn_password_check(raw):
    """Spend the same time as a real check so unknown accounts cannot be detected by timing."""
    global _dummy_hash
    if _dummy_hash is None:
        _dummy_hash = hash_password("securegate-timing-equaliser")
    verify_password(_dummy_hash, raw)


def validate_password_strength(password, username="", email="", full_name=""):
    """Return a list of human-readable problems (empty list = password accepted)."""
    errors = []
    if len(password) < MIN_LENGTH:
        errors.append(f"Use at least {MIN_LENGTH} characters.")
    if len(password) > MAX_LENGTH:
        errors.append(f"Use at most {MAX_LENGTH} characters.")
    if not re.search(r"[a-z]", password):
        errors.append("Add a lowercase letter.")
    if not re.search(r"[A-Z]", password):
        errors.append("Add an uppercase letter.")
    if not re.search(r"\d", password):
        errors.append("Add a number.")
    if not re.search(r"[^A-Za-z0-9]", password):
        errors.append("Add a symbol such as ! @ # $ %.")
    lowered = password.lower()
    if lowered in COMMON_PASSWORDS or any(f in lowered for f in WEAK_FRAGMENTS):
        errors.append("This password is too common or predictable.")
    if re.search(r"(.)\1{3,}", password):
        errors.append("Avoid repeating the same character four or more times.")
    personal = [username, (email or "").split("@")[0]] + (full_name or "").lower().split()
    for item in personal:
        item = (item or "").strip().lower()
        if len(item) >= 4 and item in lowered:
            errors.append("Do not include your name, username or email in the password.")
            break
    return errors


def strength_score(password):
    """0-4 score used for tests and mirrored by the JavaScript strength meter."""
    if not password:
        return {"score": 0, "label": "Too short"}
    points = 0
    points += len(password) >= MIN_LENGTH
    points += len(password) >= 16
    classes = sum(bool(re.search(p, password)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    points += classes >= 3
    points += classes == 4 and not validate_password_strength(password)
    labels = ["Weak", "Weak", "Fair", "Good", "Strong"]
    return {"score": points, "label": labels[points]}
