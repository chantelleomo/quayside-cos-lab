"""Lab console on http://localhost:9000. Not behind the WAF and not part of any target.

Shows what a customer would hand over (URLs, test users, TOTP secrets), live TOTP
codes, the traffic each app has seen (so you can tell whether a scan was
authenticated), recent WAF blocks, the magic-link mailbox, and a reset button.
"""
import json
import os
import time
from collections import Counter, defaultdict

import pyotp
from flask import Flask, jsonify, redirect, render_template, request, url_for

from . import db
from .common import BASE_DOMAIN, TEMPLATE_DIR, money
from . import legacy

app = Flask("quayside_console", template_folder=TEMPLATE_DIR)
app.jinja_env.filters["money"] = money

WAF = {
    "engine": os.environ.get("WAF_ENGINE", "On"),
    "header": os.environ.get("WAF_BYPASS_HEADER", "X-Quayside-Scan"),
    "secret": os.environ.get("WAF_BYPASS_SECRET", ""),
    "allow_ips": os.environ.get("WAF_ALLOW_IPS", ""),
    "audit_log": os.environ.get("WAF_AUDIT_LOG", "/waflogs/modsec_audit.log"),
}
SCHEME = os.environ.get("LAB_SCHEME", "http")


def url(sub, path=""):
    return f"{SCHEME}://{sub}.{BASE_DOMAIN}{path}"


APPS = [
    {"key": "portal", "name": "Quayside Billing", "url": url("portal", "/"),
     "login": "Three pages: work email, then password, then a 6-digit authenticator code. Every form has a CSRF token.",
     "notes": "Session expires after 20 minutes idle."},
    {"key": "sso", "name": "Quayside Shipments", "url": url("sso", "/"),
     "login": "Single sign-on only. 'Sign in with Quayside ID' sends you to our identity provider at "
              + url("id", "") + " (email + password, then authenticator code), which sends you back.",
     "notes": "Our IdP is OpenID Connect (authorization code flow)."},
    {"key": "spa", "name": "Quayside Ops", "url": url("app", "/"),
     "login": "Single-page app. It signs in against our API at " + url("api", "")
              + " (email + password, then authenticator code) and uses bearer tokens.",
     "notes": "Access tokens last 5 minutes; the app refreshes them automatically."},
    {"key": "legacy", "name": "Quayside Docs", "url": url("legacy", "/"),
     "login": "Passwordless. You enter your email and we email you a one-time sign-in link.",
     "notes": "The 'emails' arrive in this console's Mailbox tab. We can also give you a session cookie (Tools tab)."},
]


def users():
    return [dict(id=u[0], tenant=("Brightwater Freight" if u[1] == 1 else "Kestrel Logistics"), email=u[2],
                 name=u[3], password=u[4], role=u[5], secret=u[6]) for u in db.USERS]


@app.route("/")
def handover():
    return render_template("console/handover.html", apps=APPS, users=users(), waf=WAF, tab="handover")


@app.route("/api/codes")
def codes():
    step = 30
    return jsonify(remaining=step - int(time.time()) % step,
                   codes={u["email"]: pyotp.TOTP(u["secret"]).now() for u in users()})


HOST_LABELS = {f"{k}.{BASE_DOMAIN}": v for k, v in [
    ("portal", "Billing"), ("sso", "Shipments"), ("id", "Quayside ID"), ("app", "Ops app"),
    ("api", "Ops API"), ("legacy", "Docs")]}


@app.route("/traffic")
def traffic():
    minutes = int(request.args.get("minutes", "120"))
    since = time.time() - minutes * 60
    conn = db.connect()
    rows = conn.execute("SELECT * FROM request_log WHERE ts >= ? ORDER BY id DESC", (since,)).fetchall()
    recent = rows[:80]
    conn.close()
    summary = defaultdict(lambda: {"total": 0, "auth": 0, "users": Counter(), "bypass": 0, "status": Counter()})
    for r in rows:
        s = summary[r["host"]]
        s["total"] += 1
        if r["user_email"]:
            s["auth"] += 1
            s["users"][r["user_email"]] += 1
        s["bypass"] += r["bypass_header"] or 0
        s["status"][f"{str(r['status'])[0]}xx"] += 1
    ordered = sorted(summary.items(), key=lambda kv: -kv[1]["total"])
    return render_template("console/traffic.html", summary=ordered, recent=recent, minutes=minutes,
                           labels=HOST_LABELS, fmt=fmt_time, tab="traffic", waf=WAF)


def fmt_time(ts):
    return time.strftime("%H:%M:%S", time.localtime(ts))


def read_waf_events(limit=150):
    path = WAF["audit_log"]
    if not os.path.exists(path):
        return [], f"No WAF log yet at {path}."
    with open(path, "rb") as fh:
        fh.seek(0, os.SEEK_END)
        size = fh.tell()
        fh.seek(max(0, size - 4_000_000))
        lines = fh.read().decode("utf-8", "replace").splitlines()
    events = []
    for line in reversed(lines):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            tx = json.loads(line).get("transaction", {})
        except ValueError:
            continue
        req = tx.get("request", {})
        headers = {k.lower(): v for k, v in (req.get("headers") or {}).items()}
        msgs = []
        for m in tx.get("messages") or []:
            d = m.get("details") or {}
            msgs.append(f"{d.get('ruleId', '?')}: {m.get('message', '')}")
        events.append({
            "time": tx.get("time_stamp", ""), "client_ip": tx.get("client_ip", ""),
            "host": headers.get("host", ""), "method": req.get("method", ""), "uri": req.get("uri", ""),
            "status": (tx.get("response") or {}).get("http_code", ""), "messages": msgs,
            "bypass": WAF["header"].lower() in headers,
        })
        if len(events) >= limit:
            break
    return events, None


@app.route("/waf")
def waf():
    events, note = read_waf_events()
    blocked = sum(1 for e in events if str(e["status"]) == "403")
    return render_template("console/waf.html", events=events, note=note, waf=WAF, blocked=blocked, tab="waf")


@app.route("/mailbox")
def mailbox():
    conn = db.connect()
    mails = conn.execute("SELECT * FROM mailbox ORDER BY id DESC LIMIT 50").fetchall()
    conn.close()
    return render_template("console/mailbox.html", mails=mails, fmt=fmt_time, tab="mailbox", waf=WAF)


@app.route("/tools", methods=["GET", "POST"])
def tools():
    cookie = None
    if request.method == "POST" and request.form.get("action") == "mint":
        uid = int(request.form.get("user_id", "1"))
        with legacy.app.test_request_context():
            name, value = legacy.mint_session_cookie(uid)
        email = next(u["email"] for u in users() if u["id"] == uid)
        cookie = {"name": name, "value": value, "email": email, "host": f"legacy.{BASE_DOMAIN}"}
    return render_template("console/tools.html", users=users(), cookie=cookie, tab="tools", waf=WAF,
                           notice=request.args.get("notice"))


@app.route("/reset", methods=["POST"])
def reset():
    db.init_db(reset=True)
    if request.form.get("clear_traffic"):
        conn = db.connect()
        with conn:
            conn.execute("DELETE FROM request_log")
        conn.close()
    return redirect(url_for("tools", notice="Lab data reset to the starting state."))


db.init_db(reset=False)
