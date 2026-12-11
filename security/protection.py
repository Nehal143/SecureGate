"""Input validation helpers, safe redirects and secure HTTP headers."""
import re
from urllib.parse import urlparse

from flask import has_request_context, request

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,30}$")
# Starts with a letter; then letters, spaces, dots, apostrophes and hyphens only (no < > digits).
NAME_RE = re.compile(r"^[^\W\d_](?:[^\W\d_]|[ .'\-]){1,79}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?"
                      r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?)*\.[A-Za-z]{2,}$")
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

CSP = (
    "default-src 'self'; "
    "script-src 'self' https://cdn.jsdelivr.net; "
    "style-src 'self' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://fonts.googleapis.com; "
    "font-src 'self' https://cdnjs.cloudflare.com https://fonts.gstatic.com; "
    "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
    "base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
)


def clean(value, max_length=None):
    """Strip control characters and surrounding whitespace."""
    value = _CONTROL_CHARS.sub("", value or "").strip()
    return value[:max_length] if max_length else value


def escape_like(term):
    """Escape SQL LIKE wildcards so user input is matched literally (use escape='\\')."""
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def client_ip():
    return (request.remote_addr or "unknown")[:45] if has_request_context() else "cli"


def user_agent():
    return clean(request.headers.get("User-Agent", ""), 255) if has_request_context() else "cli"


def is_safe_next(target):
    """Allow only same-site relative paths (blocks open redirects)."""
    if not target or "\\" in target or not target.startswith("/") or target.startswith("//"):
        return False
    parsed = urlparse(target)
    return not parsed.scheme and not parsed.netloc


def apply_security_headers(response):
    h = response.headers
    h["Content-Security-Policy"] = CSP
    h["X-Content-Type-Options"] = "nosniff"
    h["X-Frame-Options"] = "DENY"
    h["Referrer-Policy"] = "no-referrer"
    h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
    h["Cross-Origin-Opener-Policy"] = "same-origin"
    h["Cross-Origin-Resource-Policy"] = "same-origin"
    if request.endpoint != "static":
        h["Cache-Control"] = "no-store, max-age=0"
        h["Pragma"] = "no-cache"
    if request.is_secure:
        h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


def init_protection(app):
    app.after_request(apply_security_headers)
    if app.config.get("TRUST_PROXY"):
        from werkzeug.middleware.proxy_fix import ProxyFix
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
