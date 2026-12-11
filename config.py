"""Central configuration for SecureGate. All secrets come from environment variables."""
import os
import secrets
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
INSTANCE_DIR = BASE_DIR / "instance"
load_dotenv(BASE_DIR / ".env")


def _bool(name, default=False):
    value = os.environ.get(name)
    if value is None or value == "":
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def _int(name, default):
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


APP_ENV = os.environ.get("APP_ENV", "development").strip().lower()


def _persistent_secret(env_name, filename):
    """Use the env var; in development generate a random value once and keep it in instance/."""
    value = os.environ.get(env_name, "").strip()
    if value:
        return value
    if APP_ENV == "production":
        raise RuntimeError(f"{env_name} must be set when APP_ENV=production")
    INSTANCE_DIR.mkdir(exist_ok=True)
    path = INSTANCE_DIR / filename
    if path.exists():
        return path.read_text(encoding="utf-8").strip()
    value = secrets.token_hex(32)
    path.write_text(value, encoding="utf-8")
    return value


class Config:
    APP_NAME = "SecureGate"
    APP_ENV = APP_ENV
    DEV_MODE = APP_ENV == "development"
    APP_BASE_URL = os.environ.get("APP_BASE_URL", "").strip().rstrip("/")

    SECRET_KEY = _persistent_secret("SECRET_KEY", "secret_key.txt")
    TOTP_ENCRYPTION_KEY = _persistent_secret("TOTP_ENCRYPTION_KEY", "totp_key.txt")

    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL", "sqlite:///securegate.db")
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Sessions / cookies
    SESSION_IDLE_SECONDS = _int("SESSION_TIMEOUT_MINUTES", 15) * 60
    SESSION_ABSOLUTE_SECONDS = 8 * 60 * 60
    PERMANENT_SESSION_LIFETIME = timedelta(seconds=SESSION_IDLE_SECONDS)
    SESSION_REFRESH_EACH_REQUEST = True
    SESSION_COOKIE_NAME = "securegate_session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _bool("SESSION_COOKIE_SECURE", APP_ENV == "production")
    TRUST_PROXY = _bool("TRUST_PROXY", False)
    MAX_CONTENT_LENGTH = 64 * 1024

    # CSRF
    WTF_CSRF_TIME_LIMIT = 3600

    # Account security policy
    MAX_FAILED_ATTEMPTS = _int("MAX_FAILED_ATTEMPTS", 3)
    LOCKOUT_MINUTES = _int("LOCKOUT_MINUTES", 15)
    PENDING_2FA_SECONDS = 300
    RESET_TOKEN_MINUTES = 30
    REQUIRE_ADMIN_2FA = _bool("REQUIRE_ADMIN_2FA", False)

    # Mail
    MAIL_SERVER = os.environ.get("MAIL_SERVER", "").strip()
    MAIL_PORT = _int("MAIL_PORT", 587)
    MAIL_USE_TLS = _bool("MAIL_USE_TLS", True)
    MAIL_USE_SSL = _bool("MAIL_USE_SSL", False)
    MAIL_USERNAME = os.environ.get("MAIL_USERNAME", "").strip()
    MAIL_PASSWORD = os.environ.get("MAIL_PASSWORD", "")
    MAIL_FROM = os.environ.get("MAIL_FROM", "").strip()
    DEV_MAIL_FILE = str(INSTANCE_DIR / "dev_mail.log")
