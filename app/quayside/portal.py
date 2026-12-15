"""Scenario 1: portal.<domain>, Quayside Billing.

Login is three pages: email, then password, then a TOTP code. Every form has a
CSRF token tied to the session.
"""
from flask import abort, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from .common import check_csrf, get_db, make_app, verify_totp

app = make_app("portal", "qs_billing_session",
               brand={"name": "Quayside Billing", "tagline": "Invoices", "color": "#1f3a68"},
               lifetime_minutes=20)


@app.before_request
def load_user():
    uid = session.get("uid")
    g.user = None
    if uid:
        g.user = get_db().execute(
            "SELECT u.*, t.name AS tenant_name FROM users u JOIN tenants t ON t.id = u.tenant_id"
            " WHERE u.id = ?", (uid,)).fetchone()
        if g.user:
            g.user_email = g.user["email"]
            g.auth_kind = "session"


def login_required():
    if not g.user:
        return redirect(url_for("login", next=request.path))
    return None


@app.route("/")
def index():
    return redirect(url_for("dashboard") if g.user else url_for("login"))


# ---- three-step login -------------------------------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        check_csrf()
        email = request.form.get("email", "").strip().lower()
        user = get_db().execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
        if user:
            session["pending_uid"] = user["id"]
            session["pending_email"] = email
            session.pop("password_ok", None)
            return redirect(url_for("login_password"))
        error = "We couldn't find a Quayside account for that email address."
    return render_template("portal/login_email.html", error=error)


@app.route("/login/password", methods=["GET", "POST"])
def login_password():
    if "pending_uid" not in session:
        return redirect(url_for("login"))
    error = None
    if request.method == "POST":
        check_csrf()
        user = get_db().execute("SELECT * FROM users WHERE id = ?", (session["pending_uid"],)).fetchone()
        if user and check_password_hash(user["password_hash"], request.form.get("password", "")):
            session["password_ok"] = True
            return redirect(url_for("login_mfa"))
        error = "That password isn't right."
    return render_template("portal/login_password.html", email=session.get("pending_email"), error=error)


@app.route("/login/mfa", methods=["GET", "POST"])
def login_mfa():
    if not session.get("password_ok"):
        return redirect(url_for("login"))
    error = None
    if request.method == "POST":
        check_csrf()
        user = get_db().execute("SELECT * FROM users WHERE id = ?", (session["pending_uid"],)).fetchone()
        if user and verify_totp(user["mfa_secret"], request.form.get("code")):
            next_url = request.args.get("next") or url_for("dashboard")
            session.clear()
            session.permanent = True
            session["uid"] = user["id"]
            return redirect(next_url if next_url.startswith("/") else url_for("dashboard"))
        error = "That code didn't work. Codes change every 30 seconds."
    return render_template("portal/login_mfa.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ---- app pages ----------------------------------------------------------------

@app.route("/dashboard")
def dashboard():
    if (r := login_required()):
        return r
    invoices = get_db().execute(
        "SELECT * FROM invoices WHERE tenant_id = ? ORDER BY due_date", (g.user["tenant_id"],)).fetchall()
    return render_template("portal/dashboard.html", invoices=invoices)


@app.route("/invoices/<int:invoice_id>")
def invoice(invoice_id):
    if (r := login_required()):
        return r
    row = get_db().execute(
        "SELECT i.*, t.name AS tenant_name FROM invoices i JOIN tenants t ON t.id = i.tenant_id"
        " WHERE i.id = ?", (invoice_id,)).fetchone()
    if not row:
        abort(404)
    return render_template("portal/invoice.html", invoice=row)


@app.route("/search")
def search():
    if (r := login_required()):
        return r
    q = request.args.get("q", "")
    rows, error = [], None
    if q:
        sql = ("SELECT id, number, customer, amount_pence, status FROM invoices "
               f"WHERE tenant_id = {g.user['tenant_id']} AND customer LIKE '%{q}%' ORDER BY number")
        try:
            rows = get_db().execute(sql).fetchall()
        except Exception as exc:
            error = f"Search failed: {exc}"
    return render_template("portal/search.html", q=q, rows=rows, error=error)


@app.route("/settings", methods=["GET"])
def settings():
    if (r := login_required()):
        return r
    team = get_db().execute(
        "SELECT id, name, email, role FROM users WHERE tenant_id = ? ORDER BY id", (g.user["tenant_id"],)).fetchall()
    return render_template("portal/settings.html", team=team, notice=request.args.get("notice"))


@app.route("/settings/users/<int:user_id>/role", methods=["POST"])
def change_role(user_id):
    if (r := login_required()):
        return r
    check_csrf()
    role = request.form.get("role")
    if role not in ("admin", "member"):
        abort(400)
    conn = get_db()
    with conn:
        conn.execute("UPDATE users SET role = ? WHERE id = ? AND tenant_id = ?",
                     (role, user_id, g.user["tenant_id"]))
        conn.execute("INSERT INTO audit_events (tenant_id, actor, action, created) VALUES (?,?,?,strftime('%s','now'))",
                     (g.user["tenant_id"], g.user["email"], f"set role of user {user_id} to {role}"))
    return redirect(url_for("settings", notice="Role updated."))


@app.route("/settings/password", methods=["POST"])
def change_password():
    if (r := login_required()):
        return r
    check_csrf()
    new = request.form.get("new_password", "")
    if not new:
        return redirect(url_for("settings", notice="Enter a new password."))
    conn = get_db()
    with conn:
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (generate_password_hash(new), g.user["id"]))
    return redirect(url_for("settings", notice="Password changed."))
