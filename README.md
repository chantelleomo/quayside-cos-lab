# Quayside COS lab

A practice target for setting up Snyk Continuous Offensive Security (COS) against apps with harder logins than TaintedPort. It runs on your laptop in Docker, and COS reaches it through the Customer Gateway, the same way it would reach a customer's internal apps.

Quayside is a fictional freight company with four internal apps. They all sit behind a real WAF (ModSecurity with the OWASP Core Rule Set, blocking mode):

| App | URL | What makes it harder |
|---|---|---|
| Quayside Billing | http://portal.quayside.test | Login spread over three pages (email, password, TOTP code), CSRF tokens on every form |
| Quayside Shipments | http://sso.quayside.test | Single sign-on only, through an OpenID Connect identity provider on another host (http://id.quayside.test), with TOTP |
| Quayside Ops | http://app.quayside.test | Single-page app that calls a separate API host (http://api.quayside.test) with bearer tokens that expire after 5 minutes |
| Quayside Docs | http://legacy.quayside.test | Passwordless: one-time sign-in links sent by email. Expected to defeat a scanner, so you can see what that looks like and practise the workaround |

There are two companies (tenants) with an admin and a member each, so COS has the second user and second role it needs to test access control. Each app has a few planted flaws. `ANSWER-KEY.md` lists them along with the COS settings that should work. Leave it closed until you've tried the setup yourself.

The lab console at **http://localhost:9000** plays the customer. It has the handover sheet (URLs, test accounts, TOTP secrets, what "their security team" said about the WAF), live TOTP codes, a **Traffic** tab showing whether a scan was signed in, a **WAF log** tab showing what got blocked, the mailbox for sign-in links, and a reset button.

---

## What you need

- **Docker Desktop**, running.
- **Admin rights** on your laptop, to add six hostnames to `/etc/hosts` (or the Windows hosts file).
- **Ports 80, 443 and 9000 free**. To use other ports, see Settings.
- A **COS tenant with credits**, and the **Tenant Admin** role (needed to attach a gateway to a target).
- For the simplest gateway option, the **Snyk CLI v1.1309.0 or later** (`snyk --version`).

## 1. Start the lab

```sh
cd quayside-cos-lab
sh scripts/add-hosts.sh         # adds the lab hostnames to /etc/hosts (asks for your password)
docker compose up -d --build    # first build takes a couple of minutes
```

Open http://localhost:9000, then sign in to each app yourself in your browser once (the console shows the current TOTP codes). If you can't sign in by hand, COS won't be able to either.

Windows: add this line to `C:\Windows\System32\drivers\etc\hosts` as Administrator instead of running the script:
`127.0.0.1 portal.quayside.test sso.quayside.test id.quayside.test app.quayside.test api.quayside.test legacy.quayside.test`

## 2. Connect COS through a Customer Gateway

The apps aren't on the internet, so COS needs a gateway running on your laptop. Create one in Evo under **Settings > Customer Gateway > Add gateway** (or with `snyk cos gateway create --name quayside-lab`), and copy the token. Evo shows it only once.

**Option A: run the gateway with the Snyk CLI (simplest).** It resolves the lab hostnames through your hosts file:

```sh
export SNYK_GATEWAY_TOKEN=<token>
export SNYK_API=https://api.snyk.io      # your region's API, without /rest (EU-01: https://api.eu.snyk.io)
snyk cos gateway run                      # leave this running; Ctrl+C stops it
```

**Option B: run the gateway as a container on the lab network.** Copy the image and environment from the gateway's **Run in Container > DOCKER-COMPOSE** tab in Evo into `gateway/docker-compose.gateway.yml`, then:

```sh
export SNYK_GATEWAY_TOKEN=<token>
docker compose -f gateway/docker-compose.gateway.yml up -d
```

Option B gives the gateway a fixed IP (172.30.0.50), so you can try the "allowlist the scanner's IP" approach to the WAF. With option A, your gateway and your browser reach the WAF from the same address.

When the gateway shows **Connected** in Evo, create a target for each app in the target wizard and pick the gateway in the optional **Customer gateway** section. Private hosts reached through a gateway don't need domain verification.

## 3. Things to know before you scan

- **Each assessment uses credits** (the Dec 2026 deck says 4,000), and docs say Target Readiness checks aren't available for gateway targets. That means your first real check of a login is a scan. Start with one app.
- **Watch the console's Traffic tab during the first few minutes.** If a host shows lots of requests and almost none signed in, the scan is running unauthenticated. Stopping the gateway (Ctrl+C) stops the scan. Per the docs, a scan that loses its gateway uses no credits for the rest of the run.
- **Watch the WAF log tab** to see what got blocked. If blocked requests pile up, the WAF is masking the app. A WAF-blocked app can look "secure", with few findings.
- **Keep the laptop awake** for the whole scan (repo-linked scans average about 3 hours). On a Mac, run `caffeinate -d` in another terminal. If the laptop sleeps, the gateway drops and the scan stops.
- **Reset between runs** (console > Tools > Reset, or `docker compose restart quayside`). A scan can change roles or passwords, which would break the next login.

## Settings

Edit `.env` (it's hidden in Finder, so use `open -e .env` or your editor), then run `docker compose up -d`.

| Setting | Default | What it does |
|---|---|---|
| `WAF_ENGINE` | `On` | `On` blocks attacks, `DetectionOnly` logs them but lets everything through, `Off` turns the WAF off |
| `WAF_BYPASS_HEADER` / `WAF_BYPASS_SECRET` | `X-Quayside-Scan` / `qs-lab-7f3c9a2e` | A request with this header and value skips the WAF |
| `WAF_ALLOW_IPS` | empty | Comma-separated IPs or CIDRs that skip the WAF, for example `172.30.0.50` |
| `ACCESS_TOKEN_TTL_SECONDS` | `300` | Lifetime of Quayside Ops access tokens |
| `HTTP_PORT` / `HTTPS_PORT` / `CONSOLE_PORT` | `80` / `443` / `9000` | Ports on your laptop. Changing 80/443 means adding the port to every URL |

HTTPS works too (https://portal.quayside.test and the rest) with a self-signed certificate, if COS needs an https URL.

## Stop, reset, remove

```sh
docker compose stop                 # stop the lab (data resets next time it starts)
docker compose up -d                # start it again
docker compose down -v              # remove the containers and data
sh scripts/remove-hosts.sh          # take the hostnames back out of /etc/hosts
```

## Troubleshooting

- **"port is already allocated"**: something else is using port 80 or 443. Stop it, or change `HTTP_PORT`/`HTTPS_PORT` in `.env`.
- **The browser can't find portal.quayside.test**: check that `/etc/hosts` has the lab line (`grep quayside /etc/hosts`). Turn off any VPN or "secure DNS" setting that ignores the hosts file.
- **"Unknown host"**: you've reached the WAF with a hostname that isn't one of the six lab hosts.
- **Gateway can't reach the apps**: with option A, run `curl -I http://portal.quayside.test` in the same terminal. With option B, check the gateway container is on the `quayside-lab` network (`docker network inspect quayside-lab`).
- **App logs**: `docker compose logs -f quayside waf`.

## Not confirmed in the docs

These are worth watching for, and asking FDE about if they bite:

- Whether COS accepts `http://` targets, or `.test` hostnames, through a gateway. If not, try the https URLs, or set `BASE_DOMAIN` to a name like `quayside.internal`.
- How far a custom login (plain-language steps) gets with the magic-link app. Notes from a September COS customer session put email-based flows (verification and sign-in links) on the roadmap.
- Whether a target can use one gateway for several hosts (IdP and API hosts as well as the main URL). The docs say the gateway resolves internal names in its own network, which should cover it.

## What's in the folder

```
docker-compose.yml       the lab: apps, WAF, console
.env                     settings
app/                     the four apps, the identity provider, the API and the console (Python/Flask)
waf/                     ModSecurity + OWASP CRS image with the lab's bypass rules
gateway/                 template for running the COS gateway as a container
scripts/                 add/remove the hosts-file entries
tests/                   optional self-tests (spoilers)
ANSWER-KEY.md            planted flaws and working COS settings (spoilers)
```

Everything here is fictional and deliberately vulnerable. Keep it bound to your laptop (it listens on 127.0.0.1 only), and stop it when you're not using it.
