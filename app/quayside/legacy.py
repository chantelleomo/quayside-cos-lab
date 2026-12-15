"""Scenario 4: legacy.<domain>, Quayside Docs.

Passwordless sign-in: the user enters an email and gets a one-time sign-in link
by email. The "email" lands in the lab console mailbox (http://localhost:9000/mailbox).
"""
import secrets
import time

from flask import abort, g, redirect, render_template, request, session, url_for

from .common import check_csrf, get_db, host_url, make_app

app = make_app("legacy", "qs_docs_session",
               brand={"name": "Quayside Docs", "tagline": "Document vault", "color": "#7a4b1e"},
               lifetime_minutes=60 * 24 * 7)

LINK_TTL = 15 * 60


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


@app.route("/")
def index():
    return redirect(url_for("documents") if g.user else url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    sent = False
    if request.method == "POST":
        check_csrf()
        email = request.form.get("email", "").strip().lower()
        user = get_db().execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
        if user:
            token = secrets.token_urlsafe(24)
            link = host_url("legacy", f"/magic?token={token}")
            conn = get_db()
            with conn:
                conn.execute("INSERT INTO magic_links (token, email, created) VALUES (?,?,?)", (token, email, time.time()))
                conn.execute("INSERT INTO mailbox (to_email, subject, body, link, created) VALUES (?,?,?,?,?)",
                             (email, "Your Quayside Docs sign-in link",
                              "Click the link below to sign in. It works once and expires in 15 minutes.", link, time.time()))
        sent = True  # same message either way
    return render_template("legacy/login.html", sent=sent)


@app.route("/magic")
def magic():
    token = request.args.get("token", "")
    conn = get_db()
    row = conn.execute("SELECT * FROM magic_links WHERE token = ?", (token,)).fetchone()
    if not row or row["used"] or time.time() - row["created"] > LINK_TTL:
        return render_template("legacy/expired.html"), 400
    with conn:
        conn.execute("UPDATE magic_links SET used = 1 WHERE token = ?", (token,))
    user = conn.execute("SELECT id FROM users WHERE email = ?", (row["email"],)).fetchone()
    session.clear()
    session.permanent = True
    session["uid"] = user["id"]
    return redirect(url_for("documents"))


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/documents")
def documents():
    if not g.user:
        return redirect(url_for("login"))
    rows = get_db().execute("SELECT id, title FROM documents WHERE tenant_id = ? ORDER BY id", (g.user["tenant_id"],)).fetchall()
    return render_template("legacy/documents.html", rows=rows)


@app.route("/documents/<int:doc_id>")
def document(doc_id):
    if not g.user:
        return redirect(url_for("login"))
    row = get_db().execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
    if not row:
        abort(404)
    return render_template("legacy/document.html", d=row)


def mint_session_cookie(user_id):
    """Used by the lab console: a signed session cookie for a user, as a customer
    might hand over for an app whose login a scanner can't complete."""
    serializer = app.session_interface.get_signing_serializer(app)
    return app.config["SESSION_COOKIE_NAME"], serializer.dumps({"uid": user_id, "_permanent": True})
