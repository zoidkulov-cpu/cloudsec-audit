"""
CloudSec Audit — FastAPI Backend Application.

AWS Academy Cloud Foundations Capstone Project.
Safe, passive security & network diagnostics + automated README.md report generator.
"""

import hashlib
import logging
import os
import re
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded

import tts
from report_generator import generate_readme_report
from scanner import normalize_domain, scan_static_file, scan_website
from verification import (
    DNS_PREFIX,
    VERIFICATION_TTL_SECONDS,
    WELL_KNOWN_PATH,
    check_domain_ownership,
    create_verification_proof,
    generate_domain_token,
    verify_verification_proof,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("cloudsec_audit")

BASE_DIR = Path(__file__).resolve().parent
TEMPLATE_PATH = BASE_DIR / "templates" / "index.html"
STATIC_DIR = BASE_DIR / "static"

ALLOWED_EXTENSIONS = {
    ".xml", ".json", ".txt", ".env", ".yaml", ".yml",
    ".conf", ".ini", ".properties", ".log", ".cfg", ".plist", ".gradle",
}
MAX_FILE_SIZE_MB = 20
MAX_FILE_SIZE_BYTES = MAX_FILE_SIZE_MB * 1024 * 1024  # 20 MB
UPLOAD_READ_CHUNK_BYTES = 1024 * 1024  # read uploads 1 MB at a time
MAX_README_DOWNLOAD_BYTES = 1 * 1024 * 1024  # 1 MB


def get_client_ip(request: Request) -> str:
    """Extract real client IP behind Render/reverse proxy via X-Forwarded-For."""
    forwarded_for = request.headers.get("X-Forwarded-For")
    if forwarded_for:
        first_ip = forwarded_for.split(",")[0].strip()
        if first_ip:
            return first_ip
    if request.client and request.client.host:
        return request.client.host
    return "127.0.0.1"


limiter = Limiter(key_func=get_client_ip)

app = FastAPI(
    title="CloudSec Audit",
    description="Passive Web & Static Security Diagnostics with Automated README.md Reporting",
    version="1.1.0",
)
app.state.limiter = limiter

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.exception_handler(RateLimitExceeded)
async def rate_limit_handler(request: Request, exc: RateLimitExceeded) -> JSONResponse:
    """Return a clear bilingual 429 response when rate limit is exceeded."""
    logger.warning("Rate limit exceeded for IP %s on %s", get_client_ip(request), request.url.path)
    return JSONResponse(
        status_code=429,
        content={
            "detail": (
                "Juda ko'p so'rov yuborildi (daqiqasiga maks. 5 ta). Iltimos, biroz kuting. / "
                "Rate limit exceeded (max 5 requests per minute). Please try again shortly."
            )
        },
    )


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    """Attach strict HTTP Security Headers (no unsafe-inline) to every response."""
    response = await call_next(request)
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        "media-src 'self' blob:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'"
    )
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    return response


class WebScanRequest(BaseModel):
    target: str
    lang: Literal["uz", "en", "ru"] = "uz"
    mode: Literal["passive", "active"] = "passive"
    verification: str | None = None


class VerifyDomainRequest(BaseModel):
    target: str


class DownloadReportRequest(BaseModel):
    readme_md: str
    filename: str = "README.md"


@app.get("/", response_class=HTMLResponse)
async def serve_index() -> HTMLResponse:
    """Serve the single-page dark cybersecurity dashboard."""
    if not TEMPLATE_PATH.exists():
        logger.error("Template file missing: %s", TEMPLATE_PATH)
        raise HTTPException(status_code=500, detail="Ichki server xatoligi yuz berdi.")
    html = TEMPLATE_PATH.read_text(encoding="utf-8")
    return HTMLResponse(content=_with_asset_versions(html))


def _static_version() -> str:
    """Short hash of the static files, so every deploy gets new asset URLs."""
    digest = hashlib.sha256()
    for path in sorted(STATIC_DIR.glob("*")):
        if path.is_file():
            digest.update(path.name.encode())
            digest.update(path.read_bytes())
    return digest.hexdigest()[:10]


STATIC_VERSION = _static_version()
_ASSET_RE = re.compile(r'((?:href|src)="/static/[^"?]+\.(?:css|js|svg))"')


def _with_asset_versions(html: str) -> str:
    """Append ?v=<hash> to /static CSS and JS links so browsers never mix an old
    cached stylesheet or script with a new page."""
    return _ASSET_RE.sub(rf'\1?v={STATIC_VERSION}"', html)


@app.get("/health")
async def health_check() -> dict[str, str]:
    """Health check endpoint for Render.com deployment."""
    return {"status": "ok", "service": "CloudSec Audit"}


@app.post("/api/verify/start")
def api_verify_start(payload: VerifyDomainRequest) -> dict:
    """Generate a stateless HMAC-SHA256 verification token and instructions for a domain."""
    try:
        domain = normalize_domain(payload.target)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    token = generate_domain_token(domain)
    dns_value = f"{DNS_PREFIX}{token}"
    file_url = f"https://{domain}{WELL_KNOWN_PATH}"

    return {
        "domain": domain,
        "token": token,
        "dns_record": {
            "host": domain,
            "type": "TXT",
            "value": dns_value,
        },
        "file_check": {
            "url": file_url,
            "content": token,
        },
        "instructions_uz": (
            f"1-usul (DNS TXT): `{domain}` uchun `{dns_value}` qiymatli TXT yozuv qo'shing.\n"
            f"2-usul (Fayl): `{file_url}` manzilida ichida faqat `{token}` yozilgan fayl joylashtiring."
        ),
        "instructions_en": (
            f"Method 1 (DNS TXT): Add a TXT record on `{domain}` with value `{dns_value}`.\n"
            f"Method 2 (File): Host a file at `{file_url}` containing only `{token}`."
        ),
        "instructions_ru": (
            f"Способ 1 (DNS TXT): добавьте для `{domain}` TXT-запись со значением `{dns_value}`.\n"
            f"Способ 2 (Файл): разместите по адресу `{file_url}` файл, содержащий только `{token}`."
        ),
    }


@app.post("/api/verify/check")
def api_verify_check(payload: VerifyDomainRequest) -> dict:
    """Verify domain ownership via DNS TXT or /.well-known/cloudsec-verify.txt and issue a 24h signed token."""
    try:
        domain = normalize_domain(payload.target)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    expected_token = generate_domain_token(domain)
    check_res = check_domain_ownership(domain, expected_token)

    if check_res["verified"]:
        proof = create_verification_proof(domain)
        return {
            "verified": True,
            "domain": domain,
            "method": check_res["method"],
            "verification": proof,
            "expires_in_seconds": VERIFICATION_TTL_SECONDS,
        }

    return {
        "verified": False,
        "domain": domain,
        "method": None,
        "detail_uz": "Domen egaligi tasdiqlanmadi. DNS TXT yozuvi yoki /.well-known/cloudsec-verify.txt faylini tekshiring.",
        "detail_en": "Domain ownership could not be verified. Check your DNS TXT record or /.well-known/cloudsec-verify.txt file.",
        "detail_ru": "Владение доменом не подтверждено. Проверьте TXT-запись DNS или файл /.well-known/cloudsec-verify.txt.",
    }


@app.post("/api/scan-web")
@limiter.limit("5/minute")
def api_scan_web(request: Request, payload: WebScanRequest) -> dict:
    """Run passive (or verified active) DNS, SSL/TLS, HTTP Headers, and Port 80/443 diagnostics."""
    try:
        domain = normalize_domain(payload.target)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if payload.mode == "active":
        if not verify_verification_proof(payload.verification, domain):
            raise HTTPException(
                status_code=403,
                detail=(
                    "Aktiv skanerlash uchun domen egaligini tasdiqlash shart (yaroqli verification token topilmadi). / "
                    "Active scanning requires valid domain ownership verification."
                ),
            )

    try:
        result = scan_website(domain, mode=payload.mode)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Unexpected error during web scan for target=%s", payload.target)
        raise HTTPException(
            status_code=500,
            detail="Tekshiruv vaqtida ichki server xatoligi yuz berdi. Iltimos, keyinroq qayta urinib ko'ring.",
        ) from exc

    readme_md = generate_readme_report(result, lang=payload.lang)
    return {"result": result, "readme_md": readme_md}


@app.post("/api/scan-file")
@limiter.limit("5/minute")
async def api_scan_file(
    request: Request,
    file: UploadFile = File(...),
    lang: Literal["uz", "en", "ru"] = Form("uz"),
) -> dict:
    """Run safe static analysis on AndroidManifest.xml, package.json, .txt, .json, or config files."""
    filename = file.filename or "uploaded_file.txt"
    ext = Path(filename).suffix.lower()

    if ext and ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail=f"Qo'llab-quvvatlanmaydigan fayl turi: '{ext}'. Ruxsat etilgan: {', '.join(sorted(ALLOWED_EXTENSIONS))}",
        )

    # Read in chunks and stop as soon as the limit is passed, so an oversized
    # upload is never held in memory in full.
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await file.read(UPLOAD_READ_CHUNK_BYTES)
        if not chunk:
            break
        total += len(chunk)
        if total > MAX_FILE_SIZE_BYTES:
            raise HTTPException(
                status_code=413,
                detail=f"Fayl hajmi {MAX_FILE_SIZE_MB} MB dan oshmasligi kerak.",
            )
        chunks.append(chunk)
    raw_bytes = b"".join(chunks)
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Yuklangan fayl bo'sh.")

    try:
        content = raw_bytes.decode("utf-8", errors="ignore")
        result = scan_static_file(filename=filename, content=content)
        readme_md = generate_readme_report(result, lang=lang)
    except Exception as exc:
        logger.exception("Unexpected error during file scan for filename=%s", filename)
        raise HTTPException(
            status_code=500,
            detail="Faylni tahlil qilishda ichki server xatoligi yuz berdi. Iltimos, keyinroq qayta urinib ko'ring.",
        ) from exc

    return {"result": result, "readme_md": readme_md}


class TTSRequest(BaseModel):
    text: str
    lang: Literal["uz", "en", "ru"] = "uz"


@app.get("/api/tts/status")
def api_tts_status() -> dict:
    """Tell the page whether Gemini voice is configured (GEMINI_API_KEY set)."""
    return {"enabled": tts.is_enabled(), "last_error": tts.last_error, "last_path": tts.last_path, "last_ms": tts.last_ms}


@app.post("/api/tts")
@limiter.limit("30/minute")
def api_tts(request: Request, payload: TTSRequest) -> Response:
    """Read a short text aloud with Gemini TTS and return WAV audio."""
    if not tts.is_enabled():
        raise HTTPException(status_code=503, detail="tts_disabled")
    if len(payload.text) > 4000:
        raise HTTPException(status_code=413, detail="text_too_long")
    try:
        audio = tts.synthesize(payload.text, payload.lang)
    except tts.TTSError as exc:
        raise HTTPException(status_code=502, detail="tts_failed") from exc
    return Response(content=audio, media_type="audio/wav", headers={"Cache-Control": "private, max-age=3600"})


@app.post("/api/download-readme")
async def api_download_readme(payload: DownloadReportRequest) -> PlainTextResponse:
    """Return generated Markdown content as a downloadable README.md file (max 1 MB)."""
    if len(payload.readme_md.encode("utf-8", errors="ignore")) > MAX_README_DOWNLOAD_BYTES:
        raise HTTPException(
            status_code=413,
            detail="README.md hisobot hajmi 1 MB dan oshmasligi kerak.",
        )

    safe_name = Path(payload.filename).name or "README.md"
    if not safe_name.endswith(".md"):
        safe_name = "README.md"
    return PlainTextResponse(
        content=payload.readme_md,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{safe_name}"'},
    )


if __name__ == "__main__":
    import uvicorn

    port = int(os.environ.get("PORT", 8000))
    uvicorn.run("main:app", host="0.0.0.0", port=port)
