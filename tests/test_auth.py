"""Functional tests: registration, login, lockout, hashing, 2FA and password recovery."""
import re
from datetime import timedelta

import pyotp

from extensions import db
from models import LoginAttempt, PasswordResetToken, RecoveryCode, SecurityLog, User, utcnow
from security import mailer
from tests.conftest import (NEW_STRONG, STRONG, WRONG, create_user, enable_2fa, fetch, login,
                            logout, password_ok, register_payload, update_user)


# ----------------------------------------------------------------- registration
def test_registration_success_creates_user(app, client):
    response = client.post("/register", data=register_payload())
    assert response.status_code == 302 and "/login" in response.headers["Location"]
    with app.app_context():
        user = User.query.filter_by(username="alice").one()
        assert user.role == "user" and user.is_active_account


def test_registration_rejects_duplicate_username_and_email(app, client):
    create_user(app, "alice")
    r1 = client.post("/register", data=register_payload(email="other@example.com"))
    r2 = client.post("/register", data=register_payload(username="alice2"))
    assert r1.status_code == 422 and "already taken" in r1.get_data(as_text=True)
    assert r2.status_code == 422 and "already exists" in r2.get_data(as_text=True)
    with app.app_context():
        assert User.query.count() == 1


def test_registration_server_side_validation(app, client):
    bad = [
        register_payload(password="Short1!", confirm_password="Short1!"),
        register_payload(confirm_password="Different-Passw0rd!"),
        register_payload(email="not-an-email"),
        register_payload(username="a b"),
        register_payload(full_name="<b>Bob</b>"),
    ]
    for payload in bad:
        assert client.post("/register", data=payload).status_code == 422
    with app.app_context():
        assert User.query.count() == 0


def test_cannot_register_as_admin_via_mass_assignment(app, client):
    client.post("/register", data=register_payload(role="admin", is_active_account="1"))
    assert fetch(app, "alice", "role") == "user"


# ----------------------------------------------------------------- hashing
def test_passwords_are_hashed_not_plaintext(app):
    create_user(app, "alice")
    with app.app_context():
        user = User.query.filter_by(username="alice").one()
        assert STRONG not in user.password_hash
        assert user.password_hash.startswith(("scrypt:", "pbkdf2:"))
        assert user.check_password(STRONG) and not user.check_password(WRONG)
    # same password, different salt -> different hash
    create_user(app, "bob", password=STRONG)
    assert fetch(app, "alice", "password_hash") != fetch(app, "bob", "password_hash")


# ----------------------------------------------------------------- login
def test_login_success_by_username_and_email(app, client):
    create_user(app, "alice")
    r = login(client, "alice")
    assert r.status_code == 302 and "/dashboard" in r.headers["Location"]
    assert client.get("/dashboard").status_code == 200
    logout(client)
    r = login(client, "ALICE@example.com")  # email, different case
    assert r.status_code == 302


def test_login_wrong_password_and_unknown_user_look_identical(app, client):
    create_user(app, "alice")
    r1 = login(client, "alice", WRONG)
    r2 = login(client, "nobody", WRONG)
    t1, t2 = r1.get_data(as_text=True), r2.get_data(as_text=True)
    assert r1.status_code == r2.status_code == 200
    assert "Invalid credentials" in t1 and "Invalid credentials" in t2
    assert client.get("/dashboard").status_code == 302  # not signed in


def test_account_locks_after_three_failures(app, client):
    create_user(app, "alice")
    for _ in range(3):
        response = login(client, "alice", WRONG)
    assert "locked" in response.get_data(as_text=True).lower()
    # correct password is refused while locked
    response = login(client, "alice", STRONG)
    assert "locked" in response.get_data(as_text=True).lower()
    assert client.get("/dashboard").status_code == 302
    with app.app_context():
        user = User.query.filter_by(username="alice").one()
        assert user.is_locked and user.failed_attempts == 3
        mins = (user.locked_until - utcnow()).total_seconds() / 60
        assert 14 < mins <= 15
        assert SecurityLog.query.filter_by(event_type="account_locked").count() == 1
        assert LoginAttempt.query.filter_by(success=False).count() >= 4


def test_lockout_expires_after_fifteen_minutes(app, client):
    create_user(app, "alice")
    for _ in range(3):
        login(client, "alice", WRONG)
    update_user(app, "alice", locked_until=utcnow() - timedelta(minutes=1))
    assert login(client, "alice", STRONG).status_code == 302
    assert fetch(app, "alice", "failed_attempts") == 0


def test_inactive_account_cannot_sign_in(app, client):
    create_user(app, "alice", is_active_account=False)
    response = login(client, "alice", STRONG)
    assert "deactivated" in response.get_data(as_text=True)
    assert client.get("/dashboard").status_code == 302


def test_logout_ends_session(app, client):
    create_user(app, "alice")
    login(client, "alice")
    assert logout(client).status_code == 302
    assert client.get("/dashboard").status_code == 302


def test_logout_requires_post(app, client):
    assert client.get("/logout").status_code == 405


def test_login_events_are_logged(app, client):
    create_user(app, "alice")
    login(client, "alice", WRONG)
    login(client, "alice")
    with app.app_context():
        types = {e.event_type for e in SecurityLog.query.all()}
        assert {"login_failed", "login_success"} <= types


def test_user_dashboard_shows_history_and_search(app, client):
    create_user(app, "alice")
    login(client, "alice", WRONG)
    login(client, "alice")
    html = client.get("/dashboard").get_data(as_text=True)
    assert "Welcome back" in html and "Recent login history" in html
    found = client.get("/dashboard?q=bad_password").get_data(as_text=True)
    assert "bad password" in found


def test_new_device_login_sends_notification(app, client):
    create_user(app, "alice")
    login(client, "alice", headers={"User-Agent": "BrowserA/1.0"})
    logout(client)
    mailer.OUTBOX.clear()
    login(client, "alice", headers={"User-Agent": "BrowserB/2.0"})
    assert any("New sign-in" in m["subject"] for m in mailer.OUTBOX)


# ----------------------------------------------------------------- 2FA
def test_2fa_enable_and_login_flow(app, client):
    create_user(app, "alice")
    login(client, "alice")
    secret, codes = enable_2fa(client, app)
    assert len(codes) == 8 and len(set(codes)) == 8
    assert fetch(app, "alice", "totp_enabled") is True
    # secret is encrypted at rest; recovery codes are hashed
    assert secret not in fetch(app, "alice", "totp_secret_enc")
    with app.app_context():
        assert all(c.replace("-", "") != r.code_hash for c in codes for r in RecoveryCode.query.all())
    logout(client)

    update_user(app, "alice", totp_last_step=0)
    r = login(client, "alice")
    assert r.status_code == 302 and "/verify-2fa" in r.headers["Location"]
    assert client.get("/dashboard").status_code == 302  # password alone is not enough

    bad = client.post("/verify-2fa", data={"code": "000000"})
    assert "Invalid or expired" in bad.get_data(as_text=True)
    good = client.post("/verify-2fa", data={"code": pyotp.TOTP(secret).now()})
    assert good.status_code == 302 and "/dashboard" in good.headers["Location"]
    assert client.get("/dashboard").status_code == 200


def test_totp_code_cannot_be_replayed(app, client):
    create_user(app, "alice")
    login(client, "alice")
    secret, _ = enable_2fa(client, app)
    logout(client)
    update_user(app, "alice", totp_last_step=0)
    code = pyotp.TOTP(secret).now()
    login(client, "alice")
    assert client.post("/verify-2fa", data={"code": code}).status_code == 302
    logout(client)
    login(client, "alice")
    replay = client.post("/verify-2fa", data={"code": code})
    assert replay.status_code == 200 and "Invalid or expired" in replay.get_data(as_text=True)


def test_recovery_code_works_once(app, client):
    create_user(app, "alice")
    login(client, "alice")
    _, codes = enable_2fa(client, app)
    logout(client)
    login(client, "alice")
    assert client.post("/verify-2fa", data={"code": codes[0]}).status_code == 302
    logout(client)
    login(client, "alice")
    again = client.post("/verify-2fa", data={"code": codes[0]})
    assert again.status_code == 200 and "Invalid" in again.get_data(as_text=True)
    other = client.post("/verify-2fa", data={"code": codes[1].lower()})  # case-insensitive
    assert other.status_code == 302


def test_failed_2fa_codes_lock_the_account(app, client):
    create_user(app, "alice")
    login(client, "alice")
    enable_2fa(client, app)
    logout(client)
    login(client, "alice")
    for _ in range(3):
        client.post("/verify-2fa", data={"code": "000000"})
    with app.app_context():
        assert User.query.filter_by(username="alice").one().is_locked


def test_2fa_setup_rejects_wrong_code_and_stays_disabled(app, client):
    create_user(app, "alice")
    login(client, "alice")
    client.get("/security/2fa/setup")
    client.post("/security/2fa/setup", data={"code": "000000"})
    assert fetch(app, "alice", "totp_enabled") is False


def test_disable_2fa_requires_password_and_code(app, client):
    create_user(app, "alice")
    login(client, "alice")
    secret, codes = enable_2fa(client, app)
    client.post("/security/2fa/disable", data={"password": WRONG, "code": codes[0]})
    assert fetch(app, "alice", "totp_enabled") is True
    client.post("/security/2fa/disable", data={"password": STRONG, "code": codes[0]})
    assert fetch(app, "alice", "totp_enabled") is False
    assert fetch(app, "alice", "totp_secret_enc") is None
    with app.app_context():
        assert RecoveryCode.query.count() == 0


def test_provisioning_uri_is_google_authenticator_compatible(app):
    from security.twofactor import new_secret, provisioning_uri, qr_data_uri
    uri = provisioning_uri(new_secret(), "alice@example.com")
    assert uri.startswith("otpauth://totp/") and "issuer=SecureGate" in uri
    assert qr_data_uri(uri).startswith("data:image/png;base64,")


# ----------------------------------------------------------------- password recovery
def _request_reset(client, email="alice@example.com"):
    mailer.OUTBOX.clear()
    return client.post("/forgot-password", data={"email": email})


def _token_from_outbox():
    return re.search(r"/reset-password/([\w-]+)", mailer.OUTBOX[-1]["body"]).group(1)


def test_password_reset_full_flow(app, client):
    create_user(app, "alice")
    r = _request_reset(client)
    assert r.status_code == 200 and "reset link is on its way" in r.get_data(as_text=True)
    token = _token_from_outbox()
    with app.app_context():  # only a hash is stored
        record = PasswordResetToken.query.one()
        assert record.token_hash != token and len(record.token_hash) == 64
    assert client.get(f"/reset-password/{token}").status_code == 200
    weak = client.post(f"/reset-password/{token}", data={"password": "short", "confirm_password": "short"})
    assert weak.status_code == 200 and password_ok(app, "alice", STRONG)
    done = client.post(f"/reset-password/{token}", data={"password": NEW_STRONG, "confirm_password": NEW_STRONG})
    assert done.status_code == 302
    assert "Invalid credentials" in login(client, "alice", STRONG).get_data(as_text=True)
    assert login(client, "alice", NEW_STRONG).status_code == 302


def test_reset_link_is_single_use(app, client):
    create_user(app, "alice")
    _request_reset(client)
    token = _token_from_outbox()
    data = {"password": NEW_STRONG, "confirm_password": NEW_STRONG}
    assert client.post(f"/reset-password/{token}", data=data).status_code == 302
    assert client.get(f"/reset-password/{token}").status_code == 400
    assert client.post(f"/reset-password/{token}", data=data).status_code == 400


def test_reset_link_expires(app, client):
    create_user(app, "alice")
    _request_reset(client)
    token = _token_from_outbox()
    with app.app_context():
        record = PasswordResetToken.query.one()
        record.expires_at = utcnow() - timedelta(minutes=1)
        db.session.commit()
    assert client.get(f"/reset-password/{token}").status_code == 400


def test_new_reset_request_invalidates_the_old_link(app, client):
    create_user(app, "alice")
    _request_reset(client)
    old = _token_from_outbox()
    _request_reset(client)
    assert client.get(f"/reset-password/{old}").status_code == 400
    assert client.get(f"/reset-password/{_token_from_outbox()}").status_code == 200


def test_reset_does_not_reveal_whether_email_exists(app, client):
    create_user(app, "alice")
    known = _request_reset(client, "alice@example.com").get_data(as_text=True)
    unknown = _request_reset(client, "ghost@example.com").get_data(as_text=True)
    assert "reset link is on its way" in known and "reset link is on its way" in unknown
    assert mailer.OUTBOX == []  # nothing is sent for unknown addresses


def test_forged_reset_token_is_rejected(app, client):
    assert client.get("/reset-password/not-a-real-token").status_code == 400


def test_reset_unlocks_account_and_signs_out_other_sessions(app, client):
    create_user(app, "alice")
    other = app.test_client()
    login(other, "alice")
    assert other.get("/dashboard").status_code == 200
    for _ in range(3):
        login(client, "alice", WRONG)
    _request_reset(client)
    token = _token_from_outbox()
    client.post(f"/reset-password/{token}", data={"password": NEW_STRONG, "confirm_password": NEW_STRONG})
    assert other.get("/dashboard").status_code == 302  # old session is dead
    assert login(client, "alice", NEW_STRONG).status_code == 302


# ----------------------------------------------------------------- change password / profile
def test_change_password(app, client):
    create_user(app, "alice")
    login(client, "alice")
    other = app.test_client()
    login(other, "alice")
    bad = client.post("/change-password", data={"current_password": WRONG, "new_password": NEW_STRONG,
                                                 "confirm_password": NEW_STRONG})
    assert "incorrect" in bad.get_data(as_text=True)
    ok = client.post("/change-password", data={"current_password": STRONG, "new_password": NEW_STRONG,
                                               "confirm_password": NEW_STRONG})
    assert ok.status_code == 302
    assert client.get("/dashboard").status_code == 200   # this session stays signed in
    assert other.get("/dashboard").status_code == 302     # other sessions are revoked
    assert password_ok(app, "alice", NEW_STRONG)


def test_change_password_rejects_reuse_and_weak_passwords(app, client):
    create_user(app, "alice")
    login(client, "alice")
    reuse = client.post("/change-password", data={"current_password": STRONG, "new_password": STRONG,
                                                  "confirm_password": STRONG})
    assert "different" in reuse.get_data(as_text=True)
    weak = client.post("/change-password", data={"current_password": STRONG, "new_password": "password",
                                                 "confirm_password": "password"})
    assert password_ok(app, "alice", STRONG) and weak.status_code == 200


def test_profile_update_and_email_change_needs_password(app, client):
    create_user(app, "alice")
    login(client, "alice")
    client.post("/profile", data={"full_name": "Alice Renamed", "email": "alice@example.com"})
    assert fetch(app, "alice", "full_name") == "Alice Renamed"
    client.post("/profile", data={"full_name": "Alice Renamed", "email": "new@example.com"})
    assert fetch(app, "alice", "email") == "alice@example.com"
    client.post("/profile", data={"full_name": "Alice Renamed", "email": "new@example.com",
                                  "current_password": STRONG})
    assert fetch(app, "alice", "email") == "new@example.com"
