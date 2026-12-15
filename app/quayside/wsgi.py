"""One WSGI entry point that routes by Host header to the lab apps."""
import os

from . import db
from .common import BASE_DOMAIN
from . import api, idp, legacy, portal, sso

APPS = {
    "portal": portal.app,
    "sso": sso.app,
    "id": idp.app,
    "app": api.spa,
    "api": api.api,
    "legacy": legacy.app,
}


def unknown_host(environ, start_response):
    host = environ.get("HTTP_HOST", "")
    body = (f"<h1>Unknown host</h1><p>{host!s:.100} is not a Quayside lab host. Try "
            + ", ".join(f"{k}.{BASE_DOMAIN}" for k in APPS) + ".</p>").encode()
    start_response("404 Not Found", [("Content-Type", "text/html; charset=utf-8"), ("Content-Length", str(len(body)))])
    return [body]


def application(environ, start_response):
    host = environ.get("HTTP_HOST", "").split(":")[0].lower().rstrip(".")
    suffix = "." + BASE_DOMAIN
    target = APPS.get(host[: -len(suffix)]) if host.endswith(suffix) else None
    return (target or unknown_host)(environ, start_response)


db.init_db(reset=os.environ.get("RESET_ON_START", "1") == "1")
