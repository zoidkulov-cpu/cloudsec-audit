"""CloudSec TestLab: an intentionally vulnerable training site for CloudSec Audit's active mode.

ALL DATA HERE IS FAKE. Nothing on this site is a real password, key, user or database.
"""

from __future__ import annotations

import logging
import os
import threading
import time

import requests
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, Response

logger = logging.getLogger("testlab")
AUDIT_URL = os.environ.get("CLOUDSEC_AUDIT_URL", "https://cloudsec-audit.onrender.com").rstrip("/")

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

_token = {"value": os.environ.get("CLOUDSEC_VERIFY_TOKEN", "").strip()}


def _fetch_token() -> None:
    """Ask CloudSec Audit for this site's verification token (stateless HMAC, so it is stable)."""
    host = os.environ.get("RENDER_EXTERNAL_HOSTNAME", "").strip()
    if _token["value"] or not host:
        return
    for _ in range(5):
        try:
            r = requests.post(f"{AUDIT_URL}/api/verify/start", json={"target": host}, timeout=60)
            if r.status_code == 200:
                _token["value"] = r.json().get("token", "")
                logger.warning("TestLab verification token loaded for %s", host)
                return
        except requests.RequestException:
            pass
        time.sleep(20)


threading.Thread(target=_fetch_token, daemon=True).start()


# ---------------------------------------------------------------------------
# Deliberately weak response headers on every response.
# ---------------------------------------------------------------------------
@app.middleware("http")
async def weak_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Server"] = "Apache/2.4.29 (Ubuntu)"
    response.headers["X-Powered-By"] = "PHP/5.6.40"
    origin = request.headers.get("origin")
    if origin:  # reflect any Origin and allow credentials (dangerous on purpose)
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
    return response


NOT_FOUND_HTML = "<!doctype html><title>404</title><h1>Not Found</h1><p>The requested URL was not found on this server.</p>"

HOME_HTML = """<!doctype html>
<html lang="uz">
<head>
<meta charset="utf-8">
<title>TestLab Shop — o'quv uchun zaif sayt</title>
<link rel="stylesheet" href="/static/css/bootstrap-3.3.7.min.css">
<script src="/static/js/jquery-1.12.4.min.js"></script>
<style>
 body{font-family:system-ui,Segoe UI,Arial;max-width:760px;margin:40px auto;padding:0 16px;color:#1f2937}
 .warn{background:#fef3c7;border:1px solid #f59e0b;padding:12px 14px;border-radius:10px}
 form{display:grid;gap:8px;max-width:320px;margin-top:16px}
 input,button{padding:8px 10px;border-radius:8px;border:1px solid #cbd5e1}
 button{background:#4f46e5;color:#fff;border:0}
 code{background:#f1f5f9;padding:1px 5px;border-radius:5px}
</style>
</head>
<body>
<p class="warn"><b>Diqqat:</b> bu sayt <b>ataylab zaif</b> qilingan o'quv sayti. Bu yerdagi barcha parollar,
kalitlar va foydalanuvchilar <b>soxta</b>. CloudSec Audit faol rejimini sinash uchun yaratilgan.</p>
<h1>🛒 TestLab Shop</h1>
<img src="http://example.com/logo.png" alt="logo" width="1" height="1">
<p>Hisobingizga kiring:</p>
<form action="/login" method="GET">
  <input name="username" placeholder="Login (masalan: admin)">
  <input name="password" type="password" placeholder="Parol">
  <button type="submit">Kirish</button>
</form>
<p style="margin-top:24px;color:#64748b;font-size:14px">Fayllar: <a href="/uploads/">/uploads/</a> · <a href="/images/">/images/</a></p>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def home() -> HTMLResponse:
    resp = HTMLResponse(HOME_HTML)
    # Session cookie without Secure / HttpOnly / SameSite (on purpose).
    resp.headers.append("Set-Cookie", "PHPSESSID=fake8f14e45fceea167a5a36dedd4bea2543; Path=/")
    resp.headers.append("Set-Cookie", "cart_id=fake-1001; Path=/")
    return resp


@app.options("/")
def options_root() -> Response:
    return Response(status_code=200, headers={"Allow": "GET, POST, PUT, DELETE, TRACE, OPTIONS"})


@app.api_route("/login", methods=["GET", "POST"], response_class=HTMLResponse)
def login(request: Request) -> HTMLResponse:
    resp = HTMLResponse("<!doctype html><title>Login</title><p>Login yoki parol noto'g'ri (bu soxta forma).</p><a href='/'>Orqaga</a>")
    resp.headers.append("Set-Cookie", "auth_token=fake-eyJ1c2VyIjoiZ3Vlc3QifQ; Path=/")
    return resp


@app.get("/.well-known/cloudsec-verify.txt", response_class=PlainTextResponse)
def verify_token() -> Response:
    if not _token["value"]:
        return HTMLResponse(NOT_FOUND_HTML, status_code=404)
    return PlainTextResponse(_token["value"])


# ---------------------------------------------------------------------------
# Exposed "secret" files. All contents are fake training data.
# ---------------------------------------------------------------------------
FAKE_ENV = """# TestLab — SOXTA ma'lumotlar / FAKE training data
APP_ENV=production
APP_DEBUG=true
APP_KEY=base64:ZmFrZS1hcHAta2V5LWZvci10cmFpbmluZy1vbmx5LTEyMzQ1Ng==
DB_CONNECTION=mysql
DB_HOST=127.0.0.1
DB_DATABASE=testlab_shop
DB_USERNAME=shop_admin
DB_PASSWORD=Fake_P@ssw0rd_2026
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
MAIL_PASSWORD=fake-mail-pass-123
"""

FAKE_GIT_CONFIG = """[core]
\trepositoryformatversion = 0
\tfilemode = true
\tbare = false
[remote "origin"]
\turl = https://github.com/example/testlab-shop.git
\tfetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
\tremote = origin
\tmerge = refs/heads/main
"""

FAKE_WP_CONFIG = """<?php
// TestLab — FAKE training data
define('DB_NAME', 'testlab_wp');
define('DB_USER', 'wp_admin');
define('DB_PASSWORD', 'Fake_WP_Pass_2026');
define('DB_HOST', 'localhost');
define('AUTH_KEY', 'fake-auth-key-for-training-only');
"""

FAKE_SQL = """-- TestLab FAKE database dump (training data only)
CREATE TABLE users (id INT PRIMARY KEY, username VARCHAR(50), email VARCHAR(100), password_hash VARCHAR(100), role VARCHAR(20));
INSERT INTO users VALUES (1,'admin','admin@testlab.example','$2y$10$fakehashfakehashfakehuJ8sK2mQ9pX1vZ7rT5yW3','admin');
INSERT INTO users VALUES (2,'ali','ali@testlab.example','$2y$10$anotherfakehashvalueGq7Lp2Nn4Bb6Dd8Ff0Hh','user');
INSERT INTO users VALUES (3,'malika','malika@testlab.example','$2y$10$thirdfakehashvalueZz1Yy2Xx3Ww4Vv5Uu6Tt','user');
CREATE TABLE orders (id INT, user_id INT, total DECIMAL(10,2), card_last4 CHAR(4));
INSERT INTO orders VALUES (1001,2,149000.00,'4242'),(1002,3,89000.00,'1881');
"""

PHPINFO_HTML = """<!doctype html><title>phpinfo()</title><h1>PHP Version 5.6.40</h1>
<table><tr><td>System</td><td>Linux testlab 4.15.0 x86_64</td></tr>
<tr><td>Server API</td><td>Apache 2.0 Handler</td></tr>
<tr><td>display_errors</td><td>On</td></tr></table><p>(soxta phpinfo() sahifasi — TestLab)</p>"""

SERVER_STATUS_HTML = """<!doctype html><title>Apache Status</title><h1>Apache Server Status for testlab</h1>
<dl><dt>Server Version: Apache/2.4.29 (Ubuntu)</dt><dt>Current Time: (fake)</dt>
<dt>Total accesses: 4242 - Total Traffic: 12.3 MB</dt></dl><p>(soxta — TestLab)</p>"""

FILES: dict[str, tuple[bytes, str]] = {
    "/.git/HEAD": (b"ref: refs/heads/main\n", "text/plain"),
    "/.git/config": (FAKE_GIT_CONFIG.encode(), "text/plain"),
    "/.env": (FAKE_ENV.encode(), "text/plain"),
    "/.DS_Store": (b"\x00\x00\x00\x01Bud1" + b"\x00" * 64 + b"fake-ds-store-testlab", "application/octet-stream"),
    "/config.php.bak": (FAKE_WP_CONFIG.replace("wp", "shop").encode(), "application/octet-stream"),
    "/wp-config.php.bak": (FAKE_WP_CONFIG.encode(), "application/octet-stream"),
    "/backup.sql": (FAKE_SQL.encode(), "application/sql"),
    "/db.sql": (FAKE_SQL.encode(), "application/sql"),
    "/backup.zip": (b"PK\x03\x04" + b"fake-zip-testlab" * 20, "application/zip"),
    "/phpinfo.php": (PHPINFO_HTML.encode(), "text/html; charset=utf-8"),
    "/server-status": (SERVER_STATUS_HTML.encode(), "text/html; charset=utf-8"),
    "/static/js/jquery-1.12.4.min.js": (b"/*! jQuery v1.12.4 | (c) jQuery Foundation | jquery.org/license - TestLab stub */", "application/javascript"),
    "/static/css/bootstrap-3.3.7.min.css": (b"/*! Bootstrap v3.3.7 (http://getbootstrap.com) - TestLab stub */", "text/css"),
}

LISTINGS = {
    "/uploads/": ["backup.sql", "users_export.csv", "invoice_1001.pdf"],
    "/images/": ["logo.png", "banner.jpg", "admin-screenshot.png"],
}

USERS_CSV = "id,username,email,phone\n1,admin,admin@testlab.example,+998900000001\n2,ali,ali@testlab.example,+998900000002\n"


def _listing(path: str, names: list[str]) -> str:
    rows = "".join(f'<tr><td><a href="{n}">{n}</a></td><td>2026-12-01 10:00</td><td>4.2K</td></tr>' for n in names)
    return (f"<!doctype html><title>Index of {path}</title><h1>Index of {path}</h1>"
            f'<table><tr><th>Name</th><th>Last modified</th><th>Size</th></tr>'
            f'<tr><td><a href="/">Parent Directory</a></td><td></td><td>-</td></tr>{rows}</table>'
            "<address>Apache/2.4.29 (Ubuntu) Server</address>")


@app.api_route("/{full_path:path}", methods=["GET", "HEAD"])
def catch_all(full_path: str, request: Request) -> Response:
    path = "/" + full_path
    if path in FILES:
        body, ctype = FILES[path]
        return Response(content=body, media_type=ctype)
    if path in LISTINGS:
        return HTMLResponse(_listing(path, LISTINGS[path]))
    if path == "/uploads/backup.sql":
        return Response(content=FAKE_SQL.encode(), media_type="application/sql")
    if path == "/uploads/users_export.csv":
        return Response(content=USERS_CSV.encode(), media_type="text/csv")
    return HTMLResponse(NOT_FOUND_HTML, status_code=404)
