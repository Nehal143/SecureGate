"""TOTP two-factor authentication (Google Authenticator compatible) and recovery codes."""
import base64
import hmac
import io
import re
import secrets
import time

import pyotp
import qrcode

from extensions import db
from models import RecoveryCode, utcnow
from security.crypto import keyed_hash

ISSUER = "SecureGate"
RECOVERY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
RECOVERY_COUNT = 8


def new_secret():
    return pyotp.random_base32()


def provisioning_uri(secret, account_name):
    return pyotp.TOTP(secret).provisioning_uri(name=account_name, issuer_name=ISSUER)


def qr_data_uri(uri):
    """Render the otpauth:// URI as an inline PNG (black on white so every scanner reads it)."""
    qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M, box_size=8, border=3)
    qr.add_data(uri)
    qr.make(fit=True)
    image = qr.make_image(fill_color="black", back_color="white")
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buffer.getvalue()).decode("ascii")


def format_secret(secret):
    return " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))


def verify_totp(user, code):
    """Check a 6-digit code (+/-30 s clock drift). A code can never be used twice."""
    code = (code or "").strip()
    if not re.fullmatch(r"\d{6}", code):
        return False
    secret = user.get_totp_secret()
    if not secret:
        return False
    totp = pyotp.TOTP(secret)
    now = int(time.time())
    for offset in (-1, 0, 1):
        moment = now + offset * 30
        if hmac.compare_digest(totp.at(moment), code):
            step = moment // 30
            if step <= (user.totp_last_step or 0):
                return False  # replay of an already-used code
            user.totp_last_step = step
            db.session.commit()
            return True
    return False


def generate_recovery_codes(user, count=RECOVERY_COUNT):
    """Replace all recovery codes. Returns the plaintext codes ONCE; only HMACs are stored."""
    RecoveryCode.query.filter_by(user_id=user.id).delete()
    codes = []
    for _ in range(count):
        raw = "".join(secrets.choice(RECOVERY_ALPHABET) for _ in range(10))
        db.session.add(RecoveryCode(user_id=user.id, code_hash=keyed_hash(raw)))
        codes.append(f"{raw[:5]}-{raw[5:]}")
    db.session.commit()
    return codes


def use_recovery_code(user, code):
    raw = re.sub(r"[\s-]", "", code or "").upper()
    if not re.fullmatch(f"[{RECOVERY_ALPHABET}]{{10}}", raw):
        return False
    record = RecoveryCode.query.filter_by(user_id=user.id, code_hash=keyed_hash(raw), used_at=None).first()
    if record is None:
        return False
    record.used_at = utcnow()
    db.session.commit()
    return True


def verify_second_factor(user, code):
    """Accept either a TOTP code or a recovery code. Returns 'totp', 'recovery' or None."""
    code = (code or "").strip()
    if re.fullmatch(r"\d{6}", code):
        return "totp" if verify_totp(user, code) else None
    return "recovery" if use_recovery_code(user, code) else None


def remaining_codes_hint(user):
    count = RecoveryCode.query.filter_by(user_id=user.id, used_at=None).count()
    hint = f"You have {count} recovery code(s) left."
    return hint + (" Generate a new set soon." if count <= 2 else "")
