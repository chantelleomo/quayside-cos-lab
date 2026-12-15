"""Scenario 3: app.<domain> (single-page app) and api.<domain> (JSON API).

The browser app calls the API on a different host with a short-lived bearer
token (JWT). Sign-in is email + password, then a TOTP code, then the API returns
an access token and a refresh token.
"""
import os
import secrets
import time

import jwt
from flask import Flask, g, jsonify, request, send_from_directory
from werkzeug.security import check_password_hash

from .common import BASE_DOMAIN, STATIC_DIR, derive_secret, get_db, make_app, verify_totp

ACCESS_TTL = int(os.environ.get("ACCESS_TOKEN_TTL_SECONDS", "300"))
REFRESH_TTL = int(os.environ.get("REFRESH_TOKEN_TTL_SECONDS", "3600"))
JWT_SECRET = derive_secret("api-jwt")
MFA_SECRET = derive_secret("api-mfa-step")

api = make_app("api", "qs_api_unused",
               brand={"name": "Quayside API", "tagline": "v1", "color": "#5b3fa6"})

USER_COLUMNS = {"name", "email", "job_title", "role", "tenant_id"}


# ---- CORS: only the Quayside Ops app may call the API from a browser ---------

def allowed_origin(origin):
    if not origin or "://" not in origin:
        return False
    host = origin.split("://", 1)[1].split("/")[0].split(":")[0]
    return host == f"app.{BASE_DOMAIN}"


@api.before_request
def cors_preflight():
    if request.method == "OPTIONS":
        resp = api.make_default_options_response()
        return add_cors(resp)
    return None


@api.after_request
def add_cors(resp):
    origin = request.headers.get("Origin")
    if allowed_origin(origin):
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Vary"] = "Origin"
        resp.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type"
        resp.headers["Access-Control-Allow-Methods"] = "GET, POST, PATCH, OPTIONS"
        resp.headers["Access-Control-Max-Age"] = "600"
    return resp


# ---- tokens -------------------------------------------------------------------

def issue_tokens(user):
    now = int(time.time())
    access = jwt.encode({"sub": str(user["id"]), "tid": user["tenant_id"], "role": user["role"],
                         "email": user["email"], "iat": now, "exp": now + ACCESS_TTL, "typ": "access"},
                        JWT_SECRET, algorithm="HS256")
    refresh = secrets.token_urlsafe(32)
    conn = get_db()
    with conn:
        conn.execute("INSERT INTO refresh_tokens (token, user_id, expires) VALUES (?,?,?)",
                     (refresh, user["id"], now + REFRESH_TTL))
    return {"token_type": "Bearer", "access_token": access, "expires_in": ACCESS_TTL,
            "refresh_token": refresh, "refresh_expires_in": REFRESH_TTL}


def decode_access_token(token):
    header = jwt.get_unverified_header(token)
    if str(header.get("alg", "")).lower() == "none":
        # Legacy integration tokens were unsigned; still accepted here.
        claims = jwt.decode(token, options={"verify_signature": False})
        if claims.get("exp") and claims["exp"] < time.time():
            raise jwt.ExpiredSignatureError("expired")
        return claims
    return jwt.decode(token, JWT_SECRET, algorithms=["HS256"])


def current_user():
    auth = request.headers.get("Authorization", "")
    if not auth.lower().startswith("bearer "):
        return None, (jsonify(error="missing_token", message="Send Authorization: Bearer <access token>."), 401)
    try:
        claims = decode_access_token(auth.split(" ", 1)[1].strip())
    except jwt.ExpiredSignatureError:
        return None, (jsonify(error="token_expired", message="Access token expired. Use /v1/auth/refresh."), 401)
    except Exception:
        return None, (jsonify(error="invalid_token"), 401)
    user = get_db().execute("SELECT * FROM users WHERE id = ?", (claims.get("sub"),)).fetchone()
    if not user:
        return None, (jsonify(error="invalid_token"), 401)
    g.user_email = user["email"]
    g.auth_kind = "bearer"
    return user, None


def public_user(u):
    return {"id": u["id"], "name": u["name"], "email": u["email"], "role": u["role"],
            "tenant_id": u["tenant_id"], "job_title": u["job_title"]}


# ---- routes -------------------------------------------------------------------

@api.route("/")
def root():
    return jsonify(service="Quayside API", version="v1", docs="/v1/health")


@api.route("/v1/health")
def health():
    return jsonify(status="ok", time=int(time.time()))


@api.route("/v1/auth/login", methods=["POST"])
def auth_login():
    body = request.get_json(silent=True) or {}
    email = str(body.get("email", "")).strip().lower()
    user = get_db().execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if not user or not check_password_hash(user["password_hash"], str(body.get("password", ""))):
        return jsonify(error="invalid_credentials", message="Incorrect email or password."), 401
    mfa_token = jwt.encode({"sub": str(user["id"]), "exp": int(time.time()) + 300, "typ": "mfa"},
                           MFA_SECRET, algorithm="HS256")
    return jsonify(mfa_required=True, mfa_token=mfa_token)


@api.route("/v1/auth/mfa", methods=["POST"])
def auth_mfa():
    body = request.get_json(silent=True) or {}
    try:
        claims = jwt.decode(str(body.get("mfa_token", "")), MFA_SECRET, algorithms=["HS256"])
    except jwt.PyJWTError:
        return jsonify(error="mfa_session_expired", message="Start sign-in again."), 401
    user = get_db().execute("SELECT * FROM users WHERE id = ?", (claims["sub"],)).fetchone()
    if not user or not verify_totp(user["mfa_secret"], str(body.get("code", ""))):
        return jsonify(error="invalid_code", message="That code didn't work."), 401
    return jsonify(issue_tokens(user))


@api.route("/v1/auth/refresh", methods=["POST"])
def auth_refresh():
    body = request.get_json(silent=True) or {}
    conn = get_db()
    row = conn.execute("SELECT * FROM refresh_tokens WHERE token = ?", (str(body.get("refresh_token", "")),)).fetchone()
    if not row or row["expires"] < time.time():
        return jsonify(error="invalid_refresh_token", message="Sign in again."), 401
    with conn:
        conn.execute("DELETE FROM refresh_tokens WHERE token = ?", (row["token"],))
    user = conn.execute("SELECT * FROM users WHERE id = ?", (row["user_id"],)).fetchone()
    return jsonify(issue_tokens(user))


@api.route("/v1/me", methods=["GET", "PATCH"])
def me():
    user, err = current_user()
    if err:
        return err
    if request.method == "PATCH":
        body = request.get_json(silent=True) or {}
        updates = {k: v for k, v in body.items() if k in USER_COLUMNS}
        if not updates:
            return jsonify(error="nothing_to_update"), 400
        conn = get_db()
        with conn:
            for column, value in updates.items():
                conn.execute(f"UPDATE users SET {column} = ? WHERE id = ?", (value, user["id"]))
        user = conn.execute("SELECT * FROM users WHERE id = ?", (user["id"],)).fetchone()
    return jsonify(public_user(user))


@api.route("/v1/invoices")
def invoices():
    user, err = current_user()
    if err:
        return err
    rows = get_db().execute("SELECT * FROM invoices WHERE tenant_id = ? ORDER BY due_date", (user["tenant_id"],)).fetchall()
    return jsonify(invoices=[dict(r) for r in rows])


@api.route("/v1/invoices/<int:invoice_id>")
def invoice(invoice_id):
    user, err = current_user()
    if err:
        return err
    row = get_db().execute("SELECT * FROM invoices WHERE id = ? AND tenant_id = ?", (invoice_id, user["tenant_id"])).fetchone()
    if not row:
        return jsonify(error="not_found"), 404
    return jsonify(dict(row))


@api.route("/v1/team")
def team():
    user, err = current_user()
    if err:
        return err
    rows = get_db().execute("SELECT * FROM users WHERE tenant_id = ? ORDER BY id", (user["tenant_id"],)).fetchall()
    return jsonify(members=[public_user(r) for r in rows])


@api.route("/v1/users/<int:user_id>")
def user_detail(user_id):
    user, err = current_user()
    if err:
        return err
    row = get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not row:
        return jsonify(error="not_found"), 404
    data = dict(row)
    data.pop("password_hash", None)
    return jsonify(data)


@api.route("/v1/admin/audit")
def admin_audit():
    user, err = current_user()
    if err:
        return err
    if user["role"] != "admin":
        return jsonify(error="forbidden", message="Admins only."), 403
    rows = get_db().execute("SELECT * FROM audit_events WHERE tenant_id = ? ORDER BY id DESC LIMIT 50",
                            (user["tenant_id"],)).fetchall()
    return jsonify(events=[dict(r) for r in rows])


# ---- app.<domain>: the single-page app ----------------------------------------

spa = make_app("spa", "qs_spa_unused",
               brand={"name": "Quayside Ops", "tagline": "Operations", "color": "#5b3fa6"})
SPA_DIR = os.path.join(STATIC_DIR, "spa")


@spa.route("/")
def spa_index():
    return send_from_directory(SPA_DIR, "index.html")


@spa.route("/assets/<path:name>")
def spa_assets(name):
    return send_from_directory(SPA_DIR, name)


@spa.errorhandler(404)
def spa_fallback(_e):
    # Client-side routes (/invoices, /team, /profile) all load the same page.
    return send_from_directory(SPA_DIR, "index.html")
