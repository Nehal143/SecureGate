"""Shared pytest fixtures. Each test gets a brand-new app and an empty temporary database."""
import os
import re

# Deterministic, isolated settings - must be set BEFORE config.py is imported.
os.environ["APP_ENV"] = "development"
os.environ["SECRET_KEY"] = "test-secret-key-not-for-production"
os.environ["TOTP_ENCRYPTION_KEY"] = "test-totp-encryption-key"
for _name in ("MAIL_SERVER", "MAIL_USERNAME", "MAIL_PASSWORD", "APP_BASE_URL"):
    os.environ[_name] = ""

import pyotp  # noqa: E402
import pytest  # noqa: E402

from app import create_app  # noqa: E402
from config import Config  # noqa: E402
from extensions import db  # noqa: E402
from models import User  # noqa: E402
from security import mailer  # noqa: E402

STRONG = "Tr0ub4dor&Horse-Battery9"
NEW_STRONG = "N3w-Passphrase!Strong#77"
WRONG = "Wrong-Passw0rd!x1"


def make_config(tmp_path, **overrides):
    attrs = {
        "TESTING": True,
        "WTF_CSRF_ENABLED": False,
        "RATELIMIT_ENABLED": False,
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'test.db'}",
        "DEV_MAIL_FILE": str(tmp_path / "dev_mail.log"),
        "MAIL_SERVER": "",
    }
    attrs.update(overrides)
    return type("TestConfig", (Config,), attrs)


@pytest.fixture()
def app(tmp_path):
    mailer.OUTBOX.clear()
    application = create_app(make_config(tmp_path))
    yield application
    with application.app_context():
        db.session.remove()
        db.engine.dispose()


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def csrf_app(tmp_path):
    application = create_app(make_config(tmp_path, WTF_CSRF_ENABLED=True))
    yield application
    with application.app_context():
        db.session.remove()
        db.engine.dispose()


@pytest.fixture()
def limited_app(tmp_path):
    application = create_app(make_config(tmp_path, RATELIMIT_ENABLED=True))
    yield application
    with application.app_context():
        db.session.remove()
        db.engine.dispose()


# ----------------------------------------------------------------------- helpers
def create_user(app, username="alice", email=None, password=STRONG, role="user", **extra):
    with app.app_context():
        user = User(full_name=extra.pop("full_name", username.title()), username=username,
                    email=email or f"{username}@example.com", role=role, **extra)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        return user.id


def fetch(app, username, attr):
    with app.app_context():
        return getattr(User.query.filter_by(username=username).one(), attr)


def totp_secret(app, username="alice"):
    with app.app_context():
        return User.query.filter_by(username=username).one().get_totp_secret()


def password_ok(app, username, password):
    with app.app_context():
        return User.query.filter_by(username=username).one().check_password(password)


def update_user(app, username, **fields):
    with app.app_context():
        user = User.query.filter_by(username=username).one()
        for key, value in fields.items():
            setattr(user, key, value)
        db.session.commit()


def login(client, identifier="alice", password=STRONG, **kwargs):
    return client.post("/login", data={"identifier": identifier, "password": password}, **kwargs)


def logout(client):
    return client.post("/logout")


def register_payload(**overrides):
    data = {"full_name": "Alice Example", "username": "alice", "email": "alice@example.com",
            "password": STRONG, "confirm_password": STRONG}
    data.update(overrides)
    return data


def enable_2fa(client, app, username="alice"):
    """Run the real setup flow. Returns (totp_secret, recovery_codes)."""
    client.get("/security/2fa/setup")
    secret = totp_secret(app, username)
    response = client.post("/security/2fa/setup", data={"code": pyotp.TOTP(secret).now()})
    html = response.get_data(as_text=True)
    codes = re.findall(r"[A-Z2-9]{5}-[A-Z2-9]{5}", html)
    return secret, codes


def csrf_token(client, path="/login"):
    html = client.get(path).get_data(as_text=True)
    match = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', html)
    assert match, "CSRF token not found in form"
    return match.group(1)
