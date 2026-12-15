"""End-to-end check of every Quayside login through the WAF, in a real browser."""
import json, re, sys, time
import pyotp
from playwright.sync_api import sync_playwright

D = "quayside.test"
ALICE = ("alice.admin@brightwater.test", "Brightwater-Admin-26!", "3IQLRVIBN6PTTBRRQ5V7GFF34PUIKKHP")
BEN = ("ben.ops@brightwater.test", "Brightwater-Ops-26!", "FBFD5TUF5CF5TKNKWJIJ4EM3EEUN55UQ")
results = []
def check(name, cond, detail=""):
    results.append((name, bool(cond), detail)); print(("PASS " if cond else "FAIL ") + name + (f"  [{detail}]" if detail and not cond else ""))

with sync_playwright() as p:
    b = p.chromium.launch(args=["--no-proxy-server"])
    # 1. Billing portal: email -> password -> TOTP
    ctx = b.new_context(); pg = ctx.new_page()
    pg.goto(f"http://portal.{D}/"); pg.fill("#email", BEN[0]); pg.click("#continue")
    pg.fill("#password", BEN[1]); pg.click("#sign-in")
    pg.fill("#code", pyotp.TOTP(BEN[2]).now()); pg.click("#verify")
    check("portal: 3-step login lands on invoices", "Invoices" in pg.content() and pg.url.endswith("/dashboard"), pg.url)
    check("portal: sees own tenant invoices", "Pelham Timber" in pg.content() and "Arden Motors" not in pg.content())
    pg.goto(f"http://portal.{D}/invoices/2001")
    check("portal: IDOR cross-tenant invoice readable", "Kestrel" in pg.content())
    pg.goto(f"http://portal.{D}/search?q=Pelham")
    check("portal: normal search works through WAF", "BW-2026-0433" in pg.content())
    r = pg.goto(f"http://portal.{D}/search?q=x%27%20OR%201%3D1--")
    check("portal: SQLi blocked by WAF without header", r.status == 403, r.status)
    pg.goto(f"http://portal.{D}/settings")
    check("portal: member sees no role controls", "available to admins" in pg.content())
    # privilege escalation as member: post role change with own CSRF token
    tok = pg.eval_on_selector("input[name=csrf_token]", "e => e.value")
    resp = pg.request.post(f"http://portal.{D}/settings/users/2/role", form={"csrf_token": tok, "role": "admin"})
    pg.goto(f"http://portal.{D}/settings")
    check("portal: member can promote self (planted flaw)", "<span class=\"pill\">admin</span>" in pg.content())
    ctx.close()

    # 2. Shipments via OIDC SSO to id host
    ctx = b.new_context(); pg = ctx.new_page()
    pg.goto(f"http://sso.{D}/"); pg.click("#sso-login")
    check("sso: redirected to IdP host", pg.url.startswith(f"http://id.{D}/login"), pg.url)
    pg.fill("#email", ALICE[0]); pg.fill("#password", ALICE[1]); pg.click("#next")
    pg.fill("#code", pyotp.TOTP(ALICE[2]).now()); pg.click("#verify")
    check("sso: back on shipments after IdP login", pg.url == f"http://sso.{D}/shipments" and "BW-SHP-7781" in pg.content(), pg.url)
    pg.goto(f"http://sso.{D}/api/shipments/export?tenant_id=2")
    check("sso: export trusts tenant_id (planted flaw)", "KS-SHP-3310" in pg.content())
    r = pg.request.get(f"http://id.{D}/authorize?client_id=shipments-portal&response_type=code&redirect_uri=http://sso.{D}.evil.example/cb&state=x", max_redirects=0)
    check("idp: lax redirect_uri check sends code to look-alike host (planted flaw)", r.status == 302 and "evil.example/cb?code=" in r.headers.get("location", ""), r.headers.get("location"))
    r = pg.request.get(f"http://id.{D}/authorize?client_id=shipments-portal&response_type=code&redirect_uri=http://other.example/cb", max_redirects=0)
    check("idp: unrelated redirect_uri refused", r.status == 400, r.status)
    ctx.close()

    # 3. Ops SPA + API with bearer tokens (CORS through WAF)
    ctx = b.new_context(); pg = ctx.new_page()
    pg.goto(f"http://app.{D}/"); pg.wait_for_selector("#email")
    pg.fill("#email", BEN[0]); pg.fill("#password", BEN[1]); pg.click("#sign-in")
    pg.wait_for_selector("#code"); pg.fill("#code", pyotp.TOTP(BEN[2]).now()); pg.click("#verify")
    pg.wait_for_selector("text=Pelham Timber", timeout=8000)
    check("spa: login + invoices load from api host", "Pelham Timber" in pg.content())
    token = pg.evaluate("sessionStorage.getItem('qs_access_token')")
    check("spa: access token in sessionStorage", token and token.count(".") == 2)
    pg.click("text=Team"); pg.wait_for_selector("text=Alice Moreno")
    check("spa: team view works", True)
    pg.click("text=Profile"); pg.wait_for_selector("#job_title"); pg.fill("#job_title", "Ops Lead"); pg.click("text=Save"); pg.wait_for_selector("text=Saved.")
    check("spa: PATCH profile works through WAF", True)
    ctx.close()

    # 4. Docs: magic link
    ctx = b.new_context(); pg = ctx.new_page()
    pg.goto(f"http://legacy.{D}/login"); pg.fill("#email", ALICE[0]); pg.click("#send-link")
    check("legacy: link 'sent'", "emailed it a sign-in link" in pg.content())
    pg.goto("http://localhost:9000/mailbox")
    link = pg.eval_on_selector("td a", "e => e.href")
    pg.goto(link)
    check("legacy: magic link signs in", pg.url.endswith("/documents") and "rate card" in pg.content(), pg.url)
    ctx.close()

    # 5. Console pages
    ctx = b.new_context(); pg = ctx.new_page()
    pg.goto("http://localhost:9000/"); pg.wait_for_timeout(1500)
    code_cell = pg.inner_text("td.code")
    check("console: live TOTP codes render", re.fullmatch(r"\d{6}", code_cell.strip()) is not None, code_cell)
    pg.goto("http://localhost:9000/traffic")
    check("console: traffic shows signed-in users", "ben.ops@brightwater.test" in pg.content())
    pg.goto("http://localhost:9000/waf")
    check("console: WAF log shows a 942 SQLi block", "942" in pg.content() and "403" in pg.content())
    pg.goto("http://localhost:9000/tools"); pg.select_option("select[name=user_id]", "3"); pg.click("text=Create cookie")
    cells = pg.query_selector_all("td code")
    name, value = cells[1].inner_text(), cells[2].inner_text()
    check("console: cookie minted", name == "qs_docs_session" and len(value) > 20)
    ctx.close()
    ctx = b.new_context(); ctx.add_cookies([{"name": name, "value": value, "domain": f"legacy.{D}", "path": "/"}])
    pg = ctx.new_page(); pg.goto(f"http://legacy.{D}/documents")
    check("legacy: minted cookie works (Kestrel docs)", "Kestrel staff handbook" in pg.content())
    ctx.close()
    b.close()

failed = [r for r in results if not r[1]]
print(f"\n{len(results) - len(failed)}/{len(results)} passed")
sys.exit(1 if failed else 0)
