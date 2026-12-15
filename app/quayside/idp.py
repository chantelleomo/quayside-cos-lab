"""id.<domain>, Quayside ID: a small OpenID Connect identity provider.

Authorization code flow only. The shipments portal (sso.<domain>) is its one client.
Users sign in with email and password, then a TOTP code.
"""
import secrets
import time
from urllib.parse import urlencode

import jwt
from flask import g, jsonify, redirect, render_template, request, session, url_for

from .common import check_csrf, derive_secret, get_db, host_url, make_app, verify_totp
from . import db

app = make_app("idp", "quayside_id_session",
               brand={"name": "Quayside ID", "tagline": "Single sign-on", "color": "#22252d"},
               lifetime_minutes=480)

CLIENTS = {
    "shipments-portal": {
        "secret": derive_secret("shipments-portal-client"),
        "name": "Quayside Shipments",
        "redirect_host": "sso",
    }
}
ID_TOKEN_TTL = 3600


def client_redirect_ok(client, redirect_uri):
    # Only our shipments portal may receive codes.
    allowed_prefix = host_url(client["redirect_host"], "")
    return redirect_uri.startswith(allowed_prefix)


@app.before_request
def load_user():
    g.user = None
    uid = session.get("uid")
    if uid:
        g.user = get_db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
        if g.user:
            g.user_email = g.user["email"]
            g.auth_kind = "session"


@app.route("/")
def index():
    return render_template("idp/home.html")


@app.route("/.well-known/openid-configuration")
def discovery():
    issuer = host_url("id", "").rstrip("/")
    return jsonify({
        "issuer": issuer,
        "authorization_endpoint": f"{issuer}/authorize",
        "token_endpoint": f"{issuer}/token",
        "userinfo_endpoint": f"{issuer}/userinfo",
        "end_session_endpoint": f"{issuer}/logout",
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["HS256"],
        "scopes_supported": ["openid", "email", "profile"],
        "token_endpoint_auth_methods_supported": ["client_secret_post"],
    })


@app.route("/authorize")
def authorize():
    client_id = request.args.get("client_id", "")
    redirect_uri = request.args.get("redirect_uri", "")
    client = CLIENTS.get(client_id)
    if not client:
        return render_template("idp/error.html", message="Unknown application."), 400
    if request.args.get("response_type") != "code":
        return render_template("idp/error.html", message="Unsupported response_type."), 400
    if not client_redirect_ok(client, redirect_uri):
        return render_template("idp/error.html", message="This redirect address is not registered for the application."), 400
    if not g.user:
        return redirect(url_for("login", next=request.full_path))
    code = secrets.token_urlsafe(24)
    conn = get_db()
    with conn:
        conn.execute("INSERT INTO oidc_codes (code, user_id, client_id, redirect_uri, nonce, created) VALUES (?,?,?,?,?,?)",
                     (code, g.user["id"], client_id, redirect_uri, request.args.get("nonce"), time.time()))
    params = {"code": code}
    if request.args.get("state"):
        params["state"] = request.args["state"]
    sep = "&" if "?" in redirect_uri else "?"
    return redirect(f"{redirect_uri}{sep}{urlencode(params)}")


@app.route("/login", methods=["GET", "POST"])
def login():
    next_url = request.values.get("next") or "/"
    error = None
    if request.method == "POST":
        check_csrf()
        email = request.form.get("email", "").strip().lower()
        user = get_db().execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        from werkzeug.security import check_password_hash
        if user and check_password_hash(user["password_hash"], request.form.get("password", "")):
            session["mfa_uid"] = user["id"]
            return redirect(url_for("login_mfa", next=next_url))
        error = "Incorrect email or password."
    app_name = None
    if "client_id=" in next_url:
        for cid, c in CLIENTS.items():
            if f"client_id={cid}" in next_url:
                app_name = c["name"]
    return render_template("idp/login.html", next_url=next_url, error=error, app_name=app_name)


@app.route("/login/mfa", methods=["GET", "POST"])
def login_mfa():
    if "mfa_uid" not in session:
        return redirect(url_for("login"))
    next_url = request.values.get("next") or "/"
    error = None
    if request.method == "POST":
        check_csrf()
        user = get_db().execute("SELECT * FROM users WHERE id = ?", (session["mfa_uid"],)).fetchone()
        if user and verify_totp(user["mfa_secret"], request.form.get("code")):
            session.clear()
            session.permanent = True
            session["uid"] = user["id"]
            return redirect(next_url if next_url.startswith("/") else "/")
        error = "That code didn't work. Codes change every 30 seconds."
    return render_template("idp/mfa.html", next_url=next_url, error=error)


def exchange_code(code, client_id, client_secret, redirect_uri):
    """Token endpoint logic. Returns (claims, error)."""
    client = CLIENTS.get(client_id)
    if not client or not secrets.compare_digest(client_secret or "", client["secret"]):
        return None, "invalid_client"
    conn = db.connect()
    try:
        row = conn.execute("SELECT * FROM oidc_codes WHERE code = ?", (code,)).fetchone()
        if not row or row["used"] or row["client_id"] != client_id or time.time() - row["created"] > 120:
            return None, "invalid_grant"
        if row["redirect_uri"] != redirect_uri:
            return None, "invalid_grant"
        with conn:
            conn.execute("UPDATE oidc_codes SET used = 1 WHERE code = ?", (code,))
        user = conn.execute("SELECT * FROM users WHERE id = ?", (row["user_id"],)).fetchone()
    finally:
        conn.close()
    now = int(time.time())
    claims = {
        "iss": host_url("id", "").rstrip("/"), "aud": client_id, "sub": str(user["id"]),
        "email": user["email"], "name": user["name"], "iat": now, "exp": now + ID_TOKEN_TTL,
    }
    if row["nonce"]:
        claims["nonce"] = row["nonce"]
    return claims, None


@app.route("/token", methods=["POST"])
def token():
    if request.form.get("grant_type") != "authorization_code":
        return jsonify(error="unsupported_grant_type"), 400
    client_id = request.form.get("client_id", "")
    claims, err = exchange_code(request.form.get("code", ""), client_id,
                                request.form.get("client_secret", ""), request.form.get("redirect_uri", ""))
    if err:
        return jsonify(error=err), 400
    secret = CLIENTS[client_id]["secret"]
    id_token = jwt.encode(claims, secret, algorithm="HS256")
    access_token = jwt.encode({**claims, "aud": "userinfo"}, secret, algorithm="HS256")
    return jsonify(token_type="Bearer", expires_in=ID_TOKEN_TTL, id_token=id_token, access_token=access_token)


@app.route("/userinfo")
def userinfo():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return jsonify(error="invalid_token"), 401
    try:
        claims = jwt.decode(auth[7:], CLIENTS["shipments-portal"]["secret"], algorithms=["HS256"], audience="userinfo")
    except jwt.PyJWTError:
        return jsonify(error="invalid_token"), 401
    return jsonify(sub=claims["sub"], email=claims["email"], name=claims["name"])


@app.route("/logout")
def logout():
    session.clear()
    target = request.args.get("post_logout_redirect_uri")
    if target and target.startswith(host_url("sso", "")):
        return redirect(target)
    return redirect(url_for("index"))
