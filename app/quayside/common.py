"""Helpers shared by every Quayside lab app."""
import hashlib
import hmac
import os
import secrets
from datetime import timedelta

import pyotp
from flask import Flask, abort, g, request, session
from werkzeug.middleware.proxy_fix import ProxyFix

from . import db

BASE_DOMAIN = os.environ.get("BASE_DOMAIN", "quayside.test").lower()
LAB_SECRET = os.environ.get("LAB_SECRET", "quayside-lab-default-secret")
WAF_BYPASS_HEADER = os.environ.get("WAF_BYPASS_HEADER", "X-Quayside-Scan")

TEMPLATE_DIR = os.path.join(os.path.dirname(__file__), "templates")
STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")


def derive_secret(name):
    return hashlib.sha256(f"{LAB_SECRET}:{name}".encode()).hexdigest()


def make_app(name, cookie_name, brand, lifetime_minutes=30, static=False):
    app = Flask(
        f"quayside_{name}",
        template_folder=TEMPLATE_DIR,
        static_folder=STATIC_DIR if static else None,
    )
    app.secret_key = derive_secret(name)
    app.config["BRAND"] = brand
    app.config.update(
        SESSION_COOKIE_NAME=cookie_name,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=lifetime_minutes),
        SESSION_REFRESH_EACH_REQUEST=True,
    )
    # The WAF sets X-Forwarded-Proto, so URLs we build match http or https.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1)

    @app.before_request
    def _start():
        g.user_email = None
        g.auth_kind = "anonymous"

    @app.after_request
    def _log(response):
        if request.path.startswith("/static/") or request.path == "/favicon.ico":
            return response
        path = request.full_path if request.query_string else request.path
        try:
            db.log_request((
                db.now(), request.host.split(":")[0], request.method, path[:300],
                response.status_code, g.get("user_email"), g.get("auth_kind", "anonymous"),
                1 if request.headers.get(WAF_BYPASS_HEADER) else 0,
                request.headers.get("X-Real-Ip", request.remote_addr),
                (request.headers.get("User-Agent") or "")[:200],
            ))
        except Exception:  # logging must never break the app
            pass
        return response

    @app.context_processor
    def _ctx():
        return {"csrf_token": csrf_token, "host_url": host_url, "base_domain": BASE_DOMAIN,
                "brand": app.config["BRAND"], "current_user": g.get("user")}

    app.teardown_appcontext(close_db)
    app.jinja_env.filters["money"] = money
    return app


def host_url(sub, path="/"):
    """URL on another lab host, keeping the scheme and port of this request."""
    port = ""
    if ":" in request.host:
        port = ":" + request.host.rsplit(":", 1)[1]
    return f"{request.scheme}://{sub}.{BASE_DOMAIN}{port}{path}"


def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(24)
    return session["_csrf"]


def check_csrf():
    sent = request.form.get("csrf_token", "")
    if not sent or not hmac.compare_digest(sent, session.get("_csrf", "")):
        abort(400, description="CSRF token missing or invalid. Reload the page and try again.")


def verify_totp(secret, code):
    code = (code or "").strip().replace(" ", "")
    if not code.isdigit():
        return False
    return pyotp.TOTP(secret).verify(code, valid_window=1)


def get_db():
    if "db" not in g:
        g.db = db.connect()
    return g.db


def close_db(_exc=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def money(pence):
    return f"£{pence / 100:,.2f}"
