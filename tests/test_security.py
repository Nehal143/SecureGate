"""Security tests: CSRF, injection, XSS, headers, access control, sessions, rate limiting."""
import time

import pytest

from models import SecurityLog, User
from security.password import hash_password, strength_score, validate_password_strength
from security.protection import is_safe_next
from tests.conftest import (STRONG, WRONG, create_user, csrf_token, fetch, login, register_payload)


# ----------------------------------------------------------------- CSRF
def test_post_without_csrf_token_is_rejected(csrf_app):
    create_user(csrf_app, "alice")
    client = csrf_app.test_client()
    response = client.post("/login", data={"identifier": "alice", "password": STRONG})
    assert response.status_code == 400
    assert client.get("/dashboard").status_code == 302
    with csrf_app.app_context():
        assert SecurityLog.query.filter_by(event_type="csrf_failure").count() >= 1


def test_post_with_valid_csrf_token_is_accepted(csrf_app):
    create_user(csrf_app, "alice")
    client = csrf_app.test_client()
    token = csrf_token(client)
    response = client.post("/login", data={"identifier": "alice", "password": STRONG, "csrf_token": token})
    assert response.status_code == 302


def test_forged_csrf_token_is_rejected(csrf_app):
    create_user(csrf_app, "alice")
    client = csrf_app.test_client()
    csrf_token(client)
    response = client.post("/login", data={"identifier": "alice", "password": STRONG,
                                           "csrf_token": "forged.token.value"})
    assert response.status_code == 400


def test_logout_and_admin_actions_need_csrf(csrf_app):
    create_user(csrf_app, "alice")
    client = csrf_app.test_client()
    token = csrf_token(client)
    client.post("/login", data={"identifier": "alice", "password": STRONG, "csrf_token": token})
    assert client.post("/logout").status_code == 400
    assert client.get("/dashboard").status_code == 200  # still signed in


# ----------------------------------------------------------------- SQL injection
SQLI = ["' OR '1'='1", "' OR 1=1 --", "admin'--", "alice' OR 'a'='a", "'; DROP TABLE users; --",
        "\" OR \"\"=\"", "alice') OR ('1'='1"]


@pytest.mark.parametrize("payload", SQLI)
def test_sql_injection_cannot_bypass_login(app, client, payload):
    create_user(app, "alice")
    login(client, payload, payload)
    login(client, "alice", payload)
    assert client.get("/dashboard").status_code == 302
    with app.app_context():
        assert User.query.count() == 1  # tables intact


def test_sql_injection_in_search_fields_is_harmless(app, client):
    create_user(app, "alice")
    create_user(app, "root", role="admin", email="root@example.com")
    login(client, "alice")
    for payload in SQLI + ["%", "_", "%' OR 1=1 --"]:
        assert client.get("/dashboard", query_string={"q": payload}).status_code == 200
    client.post("/logout")
    login(client, "root")
    for payload in SQLI:
        assert client.get("/admin/users", query_string={"q": payload}).status_code == 200
        assert client.get("/admin/logs", query_string={"q": payload, "event": payload}).status_code == 200
    with app.app_context():
        assert User.query.count() == 2


def test_like_wildcards_are_matched_literally(app, client):
    create_user(app, "alice")
    create_user(app, "bob")
    create_user(app, "root", role="admin", email="root@example.com")
    login(client, "root")
    html = client.get("/admin/users", query_string={"q": "%"}).get_data(as_text=True)
    assert "No users match" in html  # '%' is not a wildcard here


def test_sql_injection_in_registration_is_rejected(app, client):
    r = client.post("/register", data=register_payload(username="x'; DROP TABLE users;--"))
    assert r.status_code == 422
    with app.app_context():
        assert User.query.count() == 0


# ----------------------------------------------------------------- XSS
def test_xss_in_registration_fields_is_rejected(app, client):
    r = client.post("/register", data=register_payload(full_name="<script>alert(1)</script>"))
    assert r.status_code == 422
    r = client.post("/register", data=register_payload(username="<img src=x onerror=alert(1)>"))
    assert r.status_code == 422
    with app.app_context():
        assert User.query.count() == 0


def test_reflected_search_term_is_escaped(app, client):
    create_user(app, "alice")
    login(client, "alice")
    html = client.get("/dashboard", query_string={"q": "<script>alert(1)</script>"}).get_data(as_text=True)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_stored_xss_via_login_identifier_is_escaped_in_admin_logs(app, client):
    create_user(app, "root", role="admin", email="root@example.com")
    payload = "<img src=x onerror=alert(1)>"
    client.post("/login", data={"identifier": payload, "password": "x"})
    login(client, "root")
    html = client.get("/admin/logs", query_string={"view": "attempts"}).get_data(as_text=True)
    assert payload not in html and "&lt;img src=x onerror=alert(1)&gt;" in html


# ----------------------------------------------------------------- headers / cookies
def test_security_headers_present(client):
    r = client.get("/")
    h = r.headers
    assert "default-src 'self'" in h["Content-Security-Policy"]
    assert "frame-ancestors 'none'" in h["Content-Security-Policy"]
    assert h["X-Frame-Options"] == "DENY"
    assert h["X-Content-Type-Options"] == "nosniff"
    assert h["Referrer-Policy"] == "no-referrer"
    assert "no-store" in h["Cache-Control"]
    assert "Permissions-Policy" in h


def test_no_inline_scripts_in_pages(client):
    for path in ("/", "/login", "/register", "/forgot-password"):
        html = client.get(path).get_data(as_text=True)
        assert "<script>" not in html and "onclick=" not in html


def test_session_cookie_flags(app, client):
    create_user(app, "alice")
    r = login(client, "alice")
    cookie = [c for c in r.headers.getlist("Set-Cookie") if c.startswith("securegate_session")][0]
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie


def test_password_is_never_rendered_back(client):
    html = client.post("/login", data={"identifier": "alice", "password": "Secret-Value-123!"}).get_data(as_text=True)
    assert "Secret-Value-123!" not in html


# ----------------------------------------------------------------- authorization
def test_anonymous_is_redirected_from_protected_pages(client):
    for path in ("/dashboard", "/profile", "/change-password", "/security"):
        r = client.get(path)
        assert r.status_code == 302 and "/login" in r.headers["Location"]
    r = client.get("/admin/")
    assert r.status_code == 302 and "/admin/login" in r.headers["Location"]


def test_normal_user_gets_access_denied_on_admin_pages(app, client):
    create_user(app, "alice")
    login(client, "alice")
    for path in ("/admin/", "/admin/users", "/admin/logs"):
        r = client.get(path)
        assert r.status_code == 403 and "Access denied" in r.get_data(as_text=True)
    assert client.post("/admin/users/1/unlock").status_code == 403
    assert client.post("/admin/users/1/toggle-active").status_code == 403
    with app.app_context():
        assert SecurityLog.query.filter_by(event_type="unauthorized_admin_access").count() >= 3


def test_admin_can_open_admin_pages(app, client):
    create_user(app, "root", role="admin", email="root@example.com")
    login(client, "root")
    for path in ("/admin/", "/admin/users", "/admin/logs", "/admin/logs?view=attempts"):
        assert client.get(path).status_code == 200


def test_admin_portal_rejects_non_admin_accounts(app, client):
    create_user(app, "alice")
    r = client.post("/admin/login", data={"identifier": "alice", "password": STRONG})
    assert r.status_code == 200 and "Invalid credentials" in r.get_data(as_text=True)
    assert client.get("/admin/").status_code == 302  # not signed in at all


def test_admin_portal_login_goes_to_admin_dashboard(app, client):
    create_user(app, "root", role="admin", email="root@example.com")
    r = client.post("/admin/login", data={"identifier": "root", "password": STRONG})
    assert r.status_code == 302 and "/admin/" in r.headers["Location"]


def test_admin_can_unlock_and_toggle_users(app, client):
    create_user(app, "root", role="admin", email="root@example.com")
    uid = create_user(app, "alice")
    for _ in range(3):
        login(app.test_client(), "alice", WRONG)
    assert "locked" in login(app.test_client(), "alice", STRONG).get_data(as_text=True).lower()
    login(client, "root")
    client.post(f"/admin/users/{uid}/unlock")
    assert login(app.test_client(), "alice", STRONG).status_code == 302
    client.post(f"/admin/users/{uid}/toggle-active")
    assert fetch(app, "alice", "is_active_account") is False
    assert "deactivated" in login(app.test_client(), "alice", STRONG).get_data(as_text=True)
    client.post(f"/admin/users/{uid}/toggle-active")
    assert fetch(app, "alice", "is_active_account") is True


def test_deactivation_kills_live_sessions(app, client):
    create_user(app, "root", role="admin", email="root@example.com")
    uid = create_user(app, "alice")
    victim = app.test_client()
    login(victim, "alice")
    assert victim.get("/dashboard").status_code == 200
    login(client, "root")
    client.post(f"/admin/users/{uid}/toggle-active")
    assert victim.get("/dashboard").status_code == 302


def test_admin_cannot_deactivate_self_or_last_admin(app, client):
    uid = create_user(app, "root", role="admin", email="root@example.com")
    login(client, "root")
    client.post(f"/admin/users/{uid}/toggle-active")
    assert fetch(app, "root", "is_active_account") is True


def test_admin_user_search_and_filters(app, client):
    create_user(app, "root", role="admin", email="root@example.com")
    create_user(app, "alice")
    create_user(app, "bob")
    login(client, "root")
    html = client.get("/admin/users", query_string={"q": "alic"}).get_data(as_text=True)
    assert "@alice" in html and "@bob" not in html
    assert "@root" in client.get("/admin/users", query_string={"status": "admin"}).get_data(as_text=True)


# ----------------------------------------------------------------- sessions
def test_idle_session_expires(app, client):
    create_user(app, "alice")
    login(client, "alice")
    assert client.get("/dashboard").status_code == 200
    with client.session_transaction() as sess:
        sess["last_activity"] = time.time() - app.config["SESSION_IDLE_SECONDS"] - 5
    r = client.get("/dashboard")
    assert r.status_code == 302 and "/login" in r.headers["Location"]
    assert "expired" in client.get("/login").get_data(as_text=True).lower()
    with app.app_context():
        assert SecurityLog.query.filter_by(event_type="session_expired").count() == 1


def test_absolute_session_lifetime_is_enforced(app, client):
    create_user(app, "alice")
    login(client, "alice")
    with client.session_transaction() as sess:
        sess["login_at"] = time.time() - app.config["SESSION_ABSOLUTE_SECONDS"] - 5
        sess["last_activity"] = time.time()
    assert client.get("/dashboard").status_code == 302


def test_tampered_session_cookie_is_ignored(app, client):
    create_user(app, "alice")
    login(client, "alice")
    client.set_cookie("securegate_session", "tampered.value.here")
    assert client.get("/dashboard").status_code == 302


def test_pending_2fa_state_expires(app, client):
    from tests.conftest import enable_2fa
    create_user(app, "alice")
    login(client, "alice")
    enable_2fa(client, app)
    client.post("/logout")
    login(client, "alice")
    with client.session_transaction() as sess:
        sess["pending_at"] = time.time() - 10_000
    r = client.get("/verify-2fa")
    assert r.status_code == 302 and "/login" in r.headers["Location"]


def test_verify_2fa_page_needs_password_step_first(client):
    r = client.get("/verify-2fa")
    assert r.status_code == 302


# ----------------------------------------------------------------- rate limiting & redirects
def test_login_rate_limit_returns_429(limited_app):
    client = limited_app.test_client()
    codes = [client.post("/login", data={"identifier": "ghost", "password": WRONG}).status_code
             for _ in range(12)]
    assert 429 in codes and codes[0] == 200


def test_registration_rate_limit(limited_app):
    client = limited_app.test_client()
    codes = [client.post("/register", data=register_payload(username=f"user{i}", email=f"u{i}@example.com")).status_code
             for i in range(12)]
    assert 429 in codes


@pytest.mark.parametrize("target", ["https://evil.example", "//evil.example", "/\\evil.example",
                                    "javascript:alert(1)", "http://evil.example/x"])
def test_open_redirect_is_blocked(app, client, target):
    create_user(app, "alice")
    r = client.post("/login", query_string={"next": target}, data={"identifier": "alice", "password": STRONG})
    assert r.status_code == 302 and r.headers["Location"].endswith("/dashboard")


def test_safe_next_redirect_is_followed(app, client):
    create_user(app, "alice")
    r = client.post("/login?next=/profile", data={"identifier": "alice", "password": STRONG})
    assert r.headers["Location"].endswith("/profile")


def test_is_safe_next_unit():
    assert is_safe_next("/profile") and is_safe_next("/admin/users?page=2")
    assert not any(is_safe_next(x) for x in ("", None, "//x.com", "http://x.com", "\\x", "javascript:1"))


# ----------------------------------------------------------------- password policy
@pytest.mark.parametrize("pw", ["Short1!", "alllowercase123!", "ALLUPPERCASE123!", "NoDigitsHere!!ab",
                                "NoSymbolsHere1234", "Password123!ab", "aaaaBBBB1111!!!!x"])
def test_weak_passwords_are_rejected(pw):
    assert validate_password_strength(pw)


def test_policy_blocks_personal_information():
    assert validate_password_strength("Xalice_wonderland9!", username="alice_wonderland")
    assert validate_password_strength("Johnsmith-2026!!", full_name="John Smith")


def test_strong_password_is_accepted_and_scored():
    assert validate_password_strength(STRONG) == []
    assert strength_score(STRONG)["score"] == 4
    assert strength_score("abc")["score"] == 0


def test_hash_is_salted_and_not_reversible():
    a, b = hash_password(STRONG), hash_password(STRONG)
    assert a != b and STRONG not in a
