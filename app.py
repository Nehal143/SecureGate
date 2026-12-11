"""SecureGate - application factory and entry point.   Run with:  python app.py"""
import os

from flask import Flask, g, render_template, request
from flask_wtf.csrf import CSRFError

from config import Config
from extensions import csrf, db, limiter


def create_app(config_object=Config):
    app = Flask(__name__)
    app.config.from_object(config_object)

    import models  # noqa: F401  (registers the tables)
    from routes import admin, auth, main, user
    from security.audit import log_event
    from security.authentication import load_current_user
    from security.protection import init_protection

    db.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)
    init_protection(app)
    app.before_request(load_current_user)

    app.register_blueprint(main.bp)
    app.register_blueprint(auth.bp)
    app.register_blueprint(user.bp)
    app.register_blueprint(admin.bp)

    @app.context_processor
    def inject_globals():
        return {
            "app_name": app.config["APP_NAME"],
            "current_user": getattr(g, "user", None),
            "session_timeout_seconds": app.config["SESSION_IDLE_SECONDS"],
            "dev_mode": app.config["DEV_MODE"],
        }

    def _safe_log(event, description, severity="warning"):
        try:
            log_event(event, description, severity=severity)
        except Exception:  # noqa: BLE001 - logging must never break an error page
            db.session.rollback()

    @app.errorhandler(403)
    def forbidden(_e):
        return render_template("access_denied.html"), 403

    @app.errorhandler(404)
    def not_found(_e):
        return render_template("404.html"), 404

    @app.errorhandler(CSRFError)
    def csrf_failed(_e):
        _safe_log("csrf_failure", f"CSRF validation failed on {request.method} {request.path}")
        return render_template("error.html", code=400, title="Security check failed",
                               message="Your form session expired or the request could not be verified. "
                                       "Reload the page and try again."), 400

    @app.errorhandler(429)
    def too_many(_e):
        _safe_log("rate_limit_exceeded", f"Rate limit hit on {request.method} {request.path}")
        return render_template("error.html", code=429, title="Too many requests",
                               message="You are sending requests too quickly. Wait a minute and try again."), 429

    for status, title in ((400, "Bad request"), (405, "Method not allowed"), (413, "Request too large")):
        app.register_error_handler(status, lambda e, t=title: (
            render_template("error.html", code=e.code, title=t,
                            message="The request could not be processed."), e.code))

    @app.errorhandler(500)
    def server_error(_e):
        db.session.rollback()
        return render_template("error.html", code=500, title="Something went wrong",
                               message="An unexpected error occurred. It has been logged."), 500

    with app.app_context():
        db.create_all()
    return app


if __name__ == "__main__":
    application = create_app()
    debug = Config.DEV_MODE and os.environ.get("FLASK_DEBUG", "0").lower() in ("1", "true", "yes")
    application.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)), debug=debug)
