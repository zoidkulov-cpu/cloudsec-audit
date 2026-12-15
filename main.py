"""
CloudSec Audit — FastAPI Backend Application.

AWS Academy Cloud Foundations Capstone Project.
Safe, passive security & network diagnostics + automated README.md report generator.
"""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel

from report_generator import generate_readme_report
from scanner import scan_static_file, scan_website

BASE_DIR = Path(__file__).resolve().parent
TEMPLATE_PATH = BASE_DIR / "templates" / "index.html"

ALLOWED_EXTENSIONS = {
    ".xml", ".json", ".txt", ".env", ".yaml", ".yml",
    ".conf", ".ini", ".properties", ".log", ".cfg", ".plist", ".gradle",
}
MAX_FILE_SIZE_BYTES = 20 * 1024 * 1024  # 20 MB

app = FastAPI(
    title="CloudSec Audit",
    description="Passive Web & Static Security Diagnostics with Automated README.md Reporting",
    version="1.0.0",
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    """Attach standard HTTP Security Headers to every response."""
    response = await call_next(request)
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        "connect-src 'self'"
    )
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


class WebScanRequest(BaseModel):
    target: str
    lang: Literal["uz", "en"] = "uz"


class DownloadReportRequest(BaseModel):
    readme_md: str
    filename: str = "README.md"


@app.get("/", response_class=HTMLResponse)
async def serve_index() -> HTMLResponse:
    """Serve the single-page dark cybersecurity dashboard."""
    if not TEMPLATE_PATH.exists():
        raise HTTPException(status_code=500, detail="templates/index.html topilmadi.")
    return HTMLResponse(content=TEMPLATE_PATH.read_text(encoding="utf-8"))


@app.get("/health")
async def health_check() -> dict[str, str]:
    """Health check endpoint for Render.com deployment."""
    return {"status": "ok", "service": "CloudSec Audit"}


@app.post("/api/scan-web")
def api_scan_web(payload: WebScanRequest) -> dict:
    """Run passive DNS, SSL/TLS, HTTP Headers, and Port 80/443 diagnostics."""
    try:
        result = scan_website(payload.target)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Tekshiruv vaqtida xatolik: {exc}") from exc

    readme_md = generate_readme_report(result, lang=payload.lang)
    return {"result": result, "readme_md": readme_md}


@app.post("/api/scan-file")
async def api_scan_file(
    file: UploadFile = File(...),
    lang: Literal["uz", "en"] = Form("uz"),
) -> dict:
    """Run safe static analysis on AndroidManifest.xml, package.json, .txt, .json, or config files."""
    filename = file.filename or "uploaded_file.txt"
    ext = Path(filename).suffix.lower()

    if ext and ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail=f"Qo'llab-quvvatlanmaydigan fayl turi: '{ext}'. Ruxsat etilgan: {', '.join(sorted(ALLOWED_EXTENSIONS))}",
        )

    raw_bytes = await file.read()
    if len(raw_bytes) > MAX_FILE_SIZE_BYTES:
        raise HTTPException(status_code=400, detail="Fayl hajmi 20 MB dan oshmasligi kerak.")
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Yuklangan fayl bo'sh.")

    content = raw_bytes.decode("utf-8", errors="ignore")
    result = scan_static_file(filename=filename, content=content)
    readme_md = generate_readme_report(result, lang=lang)
    return {"result": result, "readme_md": readme_md}


@app.post("/api/download-readme")
async def api_download_readme(payload: DownloadReportRequest) -> PlainTextResponse:
    """Return generated Markdown content as a downloadable README.md file."""
    safe_name = Path(payload.filename).name or "README.md"
    if not safe_name.endswith(".md"):
        safe_name = "README.md"
    return PlainTextResponse(
        content=payload.readme_md,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{safe_name}"'},
    )


if __name__ == "__main__":
    import os
    import uvicorn

    port = int(os.environ.get("PORT", 8000))
    uvicorn.run("main:app", host="0.0.0.0", port=port, reload=True)
