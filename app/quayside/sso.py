"""Scenario 2: sso.<domain>, Quayside Shipments.

There is no local login. Users sign in through Quayside ID (id.<domain>) with
the OpenID Connect authorization code flow.
"""
import secrets
from urllib.parse import urlencode

from flask import abort, g, jsonify, redirect, render_template, request, session, url_for

from . import idp
from .common import get_db, host_url, make_app

app = make_app("sso", "qs_shipments_session",
               brand={"name": "Quayside Shipments", "tagline": "Track & trace", "color": "#0f6e6e"},
               lifetime_minutes=30)

CLIENT_ID = "shipments-portal"


@app.before_request
def load_user():
    g.user = None
    uid = session.get("uid")
    if uid:
        g.user = get_db().execute(
            "SELECT u.*, t.name AS tenant_name FROM users u JOIN tenants t ON t.id = u.tenant_id WHERE u.id = ?",
            (uid,)).fetchone()
        if g.user:
            g.user_email = g.user["email"]
            g.auth_kind = "session"


def login_required():
    if not g.user:
        return redirect(url_for("landing"))
    return None


@app.route("/")
def landing():
    if g.user:
        return redirect(url_for("shipments"))
    return render_template("sso/landing.html")


@app.route("/login")
def login():
    state = secrets.token_urlsafe(16)
    nonce = secrets.token_urlsafe(16)
    session["oidc_state"] = state
    session["oidc_nonce"] = nonce
    params = {
        "client_id": CLIENT_ID,
        "response_type": "code",
        "scope": "openid email profile",
        "redirect_uri": host_url("sso", "/callback"),
        "state": state,
        "nonce": nonce,
    }
    return redirect(host_url("id", "/authorize?" + urlencode(params)))


@app.route("/callback")
def callback():
    code = request.args.get("code")
    if not code:
        return render_template("sso/error.html", message=request.args.get("error", "Sign-in was cancelled.")), 400
    claims, err = idp.exchange_code(code, CLIENT_ID, idp.CLIENTS[CLIENT_ID]["secret"], host_url("sso", "/callback"))
    if err:
        return render_template("sso/error.html", message=f"Sign-in failed ({err}). Please try again."), 400
    session.clear()
    session.permanent = True
    session["uid"] = int(claims["sub"])
    return redirect(url_for("shipments"))


@app.route("/logout")
def logout():
    session.clear()
    return redirect(host_url("id", "/logout?" + urlencode({"post_logout_redirect_uri": host_url("sso", "/")})))


@app.route("/shipments")
def shipments():
    if (r := login_required()):
        return r
    rows = get_db().execute("SELECT * FROM shipments WHERE tenant_id = ? ORDER BY eta", (g.user["tenant_id"],)).fetchall()
    return render_template("sso/shipments.html", rows=rows)


@app.route("/shipments/<int:shipment_id>")
def shipment(shipment_id):
    if (r := login_required()):
        return r
    row = get_db().execute("SELECT * FROM shipments WHERE id = ? AND tenant_id = ?",
                           (shipment_id, g.user["tenant_id"])).fetchone()
    if not row:
        abort(404)
    return render_template("sso/shipment.html", s=row)


@app.route("/api/shipments/export")
def export():
    if not g.user:
        return jsonify(error="not signed in"), 401
    try:
        tenant_id = int(request.args.get("tenant_id", g.user["tenant_id"]))
    except ValueError:
        return jsonify(error="tenant_id must be a number"), 400
    rows = get_db().execute("SELECT * FROM shipments WHERE tenant_id = ? ORDER BY id", (tenant_id,)).fetchall()
    return jsonify(tenant_id=tenant_id, shipments=[dict(r) for r in rows])
