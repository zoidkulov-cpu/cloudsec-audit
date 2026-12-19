# CloudSec TestLab — intentionally vulnerable training site

**Everything here is FAKE.** Passwords, keys, users and the "database" are made-up training data.
This site exists only to check that CloudSec Audit's **active mode** finds real misconfigurations.
Do not put real data here.

What is deliberately wrong:

| Problem | Where |
|---|---|
| No security headers (HSTS, CSP, X-Frame-Options, ...) | every page |
| Server / X-Powered-By version disclosure | every page |
| Session cookie without Secure / HttpOnly / SameSite | `/` and `POST /login` |
| CORS reflects any Origin with credentials | every page |
| Risky methods advertised (PUT, DELETE, TRACE) | `OPTIONS /` |
| Exposed `.git/HEAD`, `.git/config`, `.env`, `.DS_Store` | webroot |
| Exposed backups: `config.php.bak`, `wp-config.php.bak`, `backup.sql`, `db.sql`, `backup.zip` | webroot |
| `phpinfo.php`, `server-status` pages | webroot |
| Directory listing | `/uploads/`, `/images/` |
| Old jQuery 1.12.4 / Bootstrap 3.3.7, mixed content (http:// image), form over GET | `/` |
| No `security.txt` | — |

## Ownership verification (for active mode)

On Render, the app reads its own hostname (`RENDER_EXTERNAL_HOSTNAME`) and gets the token from
CloudSec Audit automatically, then serves it at `/.well-known/cloudsec-verify.txt`.
To set it by hand instead, add the env var `CLOUDSEC_VERIFY_TOKEN`.

## Deploy on Render (free)

New → Web Service → repo `cloudsec-audit` → **Root Directory:** `testlab`
Build: `pip install -r requirements.txt` · Start: `uvicorn app:app --host 0.0.0.0 --port $PORT` · Instance: Free
