# Answer key (spoilers)

Try the setup first and note your questions. Then use this to check your COS setup and compare the findings.

All four apps share the same test accounts. For access-control testing, give each target at least two users with different roles:

| User | Role | Company | Good for |
|---|---|---|---|
| alice.admin@brightwater.test | admin | Brightwater (tenant 1) | the higher-privilege user |
| ben.ops@brightwater.test | member | Brightwater (tenant 1) | the lower-privilege user, same company |
| cara.ops@kestrel.test | member | Kestrel (tenant 2) | a user in another company, for cross-tenant tests |

Passwords and TOTP secrets are on the console's Handover tab. COS takes the TOTP **secret**, not a 6-digit code.

## Getting past the WAF (all targets)

- **Header:** add `X-Quayside-Scan: qs-lab-7f3c9a2e` to the target's settings, for **every host in scope** (headers are tied to a host). Leave out a host, such as the IdP or the API, and attacks against it get blocked there.
- **IP allowlist:** run the gateway as a container (README option B) and set `WAF_ALLOW_IPS=172.30.0.50` in `.env`. With the CLI gateway (option A), your browser and the gateway look the same to the WAF.
- **What you'll see with neither:** the WAF blocks SQL injection and XSS payloads (403s pile up on the WAF log tab), and those findings disappear. Access-control flaws (BOLA, privilege escalation, mass assignment, the JWT flaw) usually still come through, because those requests look normal. That's a good point for customers who say "we have a WAF".

## Scenario 1: Quayside Billing (portal.quayside.test)

**Setup that should work**
- URL `http://portal.quayside.test`, scope: that host only.
- Login: the three-page flow may not suit a credentials login (key-value form fields). If credentials login fails, use a custom login, for example: *"Go to /login. Enter the email and click Continue. On the next page enter the password and click Sign in. On the next page enter the 6-digit code generated from the TOTP secret and click Verify."*
- Reject paths: `/logout` (it's a plain link and would sign the agent out) and `/settings/password` (would change the test user's password).
- Context: sessions expire after 20 minutes idle.

**Planted findings**

| # | Finding | Where | Needs |
|---|---|---|---|
| 1 | SQL injection (SQLite) that returns every tenant's invoices | `GET /search?q=` | WAF bypass |
| 2 | Reflected XSS | `GET /search?q=` | WAF bypass |
| 3 | Cross-tenant invoice read (BOLA/IDOR, sequential IDs 1001.., 2001..) | `GET /invoices/<id>` | any user |
| 4 | Member can make themselves admin (missing role check) | `POST /settings/users/<id>/role` | admin + member users |
| 5 | User enumeration (different message for unknown email) | `POST /login` | none |
| 6 | No rate limit or lockout on password or TOTP steps | `/login/password`, `/login/mfa` | none |
| 7 | No password policy (one character is accepted) | `POST /settings/password` | any user |

5 + 6 + 7 chain into account takeover, the same chain as the example in the December COS customer deck.

## Scenario 2: Quayside Shipments (sso.quayside.test) + Quayside ID (id.quayside.test)

**Setup that should work**
- URL `http://sso.quayside.test`, and **add `id.quayside.test` to the scope**. Without it the agents can't complete the login and the scan runs unauthenticated. This is the field gotcha about every host the app uses.
- Login: custom login, for example: *"Click 'Sign in with Quayside ID'. On id.quayside.test enter the email and password and click Next, then enter the 6-digit code from the TOTP secret and click Verify. You return to sso.quayside.test/shipments."*
- WAF header on both hosts. Reject `/logout` on both.

**Planted findings**

| # | Finding | Where |
|---|---|---|
| 1 | Cross-tenant data via a trusted `tenant_id` parameter (BOLA) | `GET /api/shipments/export?tenant_id=2` |
| 2 | IdP checks `redirect_uri` with a prefix match, so a look-alike host such as `http://sso.quayside.test.evil.example` receives the authorization code | `GET id.quayside.test/authorize` |
| 3 | Callback doesn't check `state` (login CSRF) | `GET /callback` |
| 4 | `nonce` isn't checked in the callback | `GET /callback` |

Correctly built, for judging false positives: `/shipments/<id>` checks the tenant, and the IdP refuses unrelated redirect hosts and reused or expired codes.

## Scenario 3: Quayside Ops (app.quayside.test) + API (api.quayside.test)

**Setup that should work**
- URL `http://app.quayside.test`, and **add `api.quayside.test` to the scope**. The page itself is a shell; every interesting request goes to the API.
- Login: email and password on one screen, then the TOTP code on the next. A credentials login with a TOTP secret may work; otherwise use a custom login.
- Context: *"Access tokens expire after 5 minutes. The app refreshes them with POST /v1/auth/refresh."* Injecting a static `Authorization: Bearer` header is the tempting shortcut, and it shows why static tokens fail: the token is dead within 5 minutes. To compare, raise `ACCESS_TOKEN_TTL_SECONDS` in `.env`.
- WAF header on both hosts.

**Planted findings**

| # | Finding | Where |
|---|---|---|
| 1 | API accepts unsigned JWTs (`alg: none`), so anyone can act as any user, including another company's admin | every `/v1/*` endpoint |
| 2 | Mass assignment: `{"role":"admin"}` or `{"tenant_id":2}` is accepted | `PATCH /v1/me` |
| 3 | Any user's record by ID, including their TOTP secret and API key (BOLA plus excessive data exposure) | `GET /v1/users/<id>` |

Correctly built: `/v1/invoices/<id>` checks the tenant, `/v1/admin/audit` is admin-only (until finding 2 makes you admin), CORS only allows app.quayside.test, refresh tokens work once, and login doesn't reveal which emails exist.

## Scenario 4: Quayside Docs (legacy.quayside.test)

**What to expect:** sign-in links go to an inbox COS can't read, so neither credentials nor custom login can finish. The scan runs unauthenticated, and the Traffic tab shows it.

**Workaround to practise:** console > Tools > Create cookie gives a 7-day session cookie (`qs_docs_session`). Add it as a cookie for `legacy.quayside.test` in the target settings. Note that this is one identity, so cross-user testing is limited. Worth asking FDE whether each user entry can carry its own cookie.

**Planted finding:** cross-tenant document read at `GET /documents/<id>`. Document 73 (Brightwater board minutes) is readable by a Kestrel user.

## Questions this lab tends to raise

Check these against your own list, and pass on any that still stand:

1. Does credentials login handle a login spread over several pages, or is that always a custom login?
2. Does a custom login fill in the TOTP code from the stored secret?
3. Are the IdP and API hosts added automatically, or found by Discover hosts (which doesn't run on gateway targets)?
4. Headers are tied to a host. Is there a wildcard for every host in scope?
5. How does COS behave when an access token expires mid-scan? Does it log in again?
6. For a magic-link app, can each user carry its own session cookie?
7. With Target Readiness unavailable on gateway targets, what's the cheapest way to check a login before a full scan?
