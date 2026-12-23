"""
CloudSec Audit — Pytest Test Suite.

Covers:
1. SSRF protection in normalize_domain & safe_get (127.0.0.1, ::1, 10.x, 169.254.169.254, private redirect)
2. Stateless HMAC-SHA256 domain verification token & 24h proof validation
3. Active checks soft-404 baseline filtering & sensitive file confirmation (mocked HTTP)
4. Scoring formula (high -20, medium -8, low -3, info 0, max -30 per category)
5. Backward compatibility of /health, /api/scan-web, /api/scan-file, /api/download-readme + active 403 gate
"""

from __future__ import annotations

import socket
import sys
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import active_checks
import report_generator
import scanner
import verification


def _fake_addrinfo(ip: str, family: int = socket.AF_INET):
    return [(family, socket.SOCK_STREAM, 6, "", (ip, 443))]


def _make_mock_response(
    *,
    status_code: int = 200,
    url: str = "https://example.com/",
    headers: dict | None = None,
    body: bytes = b"",
):
    resp = MagicMock()
    resp.status_code = status_code
    resp.url = url
    resp.headers = headers or {}
    resp.content = body
    resp.text = body.decode("utf-8", errors="ignore")
    resp.iter_content = MagicMock(return_value=[body] if body else [])
    resp.close = MagicMock()
    return resp


# ---------------------------------------------------------------------------
# 1. SSRF Tests (normalize_domain & safe_get)
# ---------------------------------------------------------------------------

class TestSSRFProtection:
    @pytest.mark.parametrize(
        "bad_target",
        [
            "http://127.0.0.1",
            "https://[::1]",
            "http://10.0.0.5",
            "http://169.254.169.254/latest/meta-data/",
            "http://localhost",
            "ftp://example.com",
            "https://example.com:8080",
        ],
    )
    def test_validate_url_blocks_forbidden_targets(self, bad_target: str):
        with pytest.raises((scanner.SSRFError, ValueError)):
            scanner.validate_url_for_ssrf(bad_target)

    @pytest.mark.parametrize(
        "resolved_ip,family",
        [
            ("127.0.0.1", socket.AF_INET),
            ("10.1.2.3", socket.AF_INET),
            ("169.254.169.254", socket.AF_INET),
            ("::1", socket.AF_INET6),
            ("fe80::1", socket.AF_INET6),
            ("::ffff:127.0.0.1", socket.AF_INET6),
        ],
    )
    def test_normalize_domain_blocks_private_dns_resolution(self, resolved_ip: str, family: int):
        with patch("scanner.socket.getaddrinfo", return_value=_fake_addrinfo(resolved_ip, family)):
            with pytest.raises(scanner.SSRFError):
                scanner.normalize_domain("evil.example.com")

    def test_normalize_domain_fails_on_dns_gaierror(self):
        with patch("scanner.socket.getaddrinfo", side_effect=socket.gaierror("NXDOMAIN")):
            with pytest.raises(ValueError, match="DNS"):
                scanner.normalize_domain("nonexistent-domain-xyz.example")

    def test_safe_get_blocks_redirect_to_private_ip(self):
        def fake_getaddrinfo(host, port, type=0):
            if host == "public.example.com":
                return _fake_addrinfo("93.184.216.34", socket.AF_INET)
            if host == "internal.example.com":
                return _fake_addrinfo("10.0.0.1", socket.AF_INET)
            raise socket.gaierror("unknown")

        redirect_resp = _make_mock_response(
            status_code=302,
            url="https://public.example.com/",
            headers={"Location": "http://internal.example.com/secret"},
        )

        with patch("scanner.socket.getaddrinfo", side_effect=fake_getaddrinfo):
            with patch("scanner.requests.request", return_value=redirect_resp):
                with pytest.raises(scanner.SSRFError):
                    scanner.safe_get("https://public.example.com/")


# ---------------------------------------------------------------------------
# 2. HMAC Domain Verification Token Tests
# ---------------------------------------------------------------------------

class TestVerificationTokens:
    def test_hmac_token_is_deterministic_24_hex(self):
        t1 = verification.generate_domain_token("example.com", secret_key="test-secret")
        t2 = verification.generate_domain_token("EXAMPLE.COM", secret_key="test-secret")
        t3 = verification.generate_domain_token("other.com", secret_key="test-secret")
        assert len(t1) == 24
        assert all(c in "0123456789abcdef" for c in t1)
        assert t1 == t2
        assert t1 != t3

    def test_signed_proof_valid_for_same_domain_only(self):
        proof = verification.create_verification_proof("example.com", secret_key="test-secret", ttl_seconds=3600)
        assert verification.verify_verification_proof(proof, "example.com", secret_key="test-secret") is True
        assert verification.verify_verification_proof(proof, "other.com", secret_key="test-secret") is False
        assert verification.verify_verification_proof(proof, "example.com", secret_key="wrong-secret") is False

    def test_expired_proof_is_rejected(self):
        proof = verification.create_verification_proof("example.com", secret_key="test-secret", ttl_seconds=-10)
        assert verification.verify_verification_proof(proof, "example.com", secret_key="test-secret") is False


# ---------------------------------------------------------------------------
# 3. Active Checks Soft-404 Filtering & Signature Confirmation
# ---------------------------------------------------------------------------

class TestActiveSoft404:
    def test_soft404_filters_false_positive_exposed_files(self):
        soft404_body = b"<html><body>Custom Not Found Page - 404</body></html>"

        def fake_safe_get(url, *, method="GET", headers=None, timeout=5.0, max_redirects=5, max_bytes=4096):
            return _make_mock_response(
                status_code=200,
                url=url,
                headers={"Content-Type": "text/html"},
                body=soft404_body,
            )

        budget = active_checks.ActiveRequestBudget(max_requests=25, delay=0.0)
        with patch("active_checks.safe_get", side_effect=fake_safe_get):
            baseline = active_checks.fetch_soft404_baseline("example.com", budget)
            findings, passed = active_checks.check_exposed_files("example.com", budget, baseline)

        assert baseline is not None
        assert findings == []
        assert len(passed) == 1

    def test_real_git_head_and_env_are_detected_and_masked(self):
        def fake_safe_get(url, *, method="GET", headers=None, timeout=5.0, max_redirects=5, max_bytes=4096):
            if "/.git/HEAD" in url:
                return _make_mock_response(status_code=200, url=url, body=b"ref: refs/heads/main\n")
            if "/.env" in url:
                return _make_mock_response(
                    status_code=200,
                    url=url,
                    body=b"DB_PASSWORD=supersecretpassword123\nAPI_KEY=mysecretkey999\n",
                )
            return _make_mock_response(status_code=404, url=url, body=b"Not Found")

        budget = active_checks.ActiveRequestBudget(max_requests=25, delay=0.0)
        with patch("active_checks.safe_get", side_effect=fake_safe_get):
            baseline = active_checks.fetch_soft404_baseline("example.com", budget)
            findings, _ = active_checks.check_exposed_files("example.com", budget, baseline)

        ids = {f["id"] for f in findings}
        assert "active_exposed_git_head" in ids
        assert "active_exposed_env_file" in ids
        env_finding = next(f for f in findings if f["id"] == "active_exposed_env_file")
        assert "supersecretpassword123" not in env_finding["evidence"]["response"]


# ---------------------------------------------------------------------------
# 4. Scoring Formula & Backward Compatibility
# ---------------------------------------------------------------------------

class TestScoringAndReport:
    def test_scoring_formula_and_category_cap(self):
        findings = [
            {"category": "HTTP Security Headers", "severity": "high"},   # -20
            {"category": "HTTP Security Headers", "severity": "high"},   # capped at -10 (total -30)
            {"category": "HTTP Security Headers", "severity": "medium"}, # capped at 0
            {"category": "DNS / Email", "severity": "low"},              # -3
            {"category": "DNS / Email", "severity": "info"},             # 0
        ]
        summary = scanner.calculate_score(findings)
        assert summary["score"] == 67
        assert summary["grade"] == "C"
        assert summary["counts"]["info"] == 1

    def test_readme_contains_owasp_and_executive_summary(self):
        sample = {
            "scan_type": "website",
            "mode": "active",
            "target": "example.com",
            "timestamp": "2026-12-16 00:00:00 UTC",
            "summary": {"score": 80, "grade": "B", "counts": {"high": 1, "medium": 0, "low": 0, "info": 0}},
            "details": {"dns": {}, "ports": {}, "ssl": {}, "http": {"headers": {}}},
            "findings": [
                {
                    "id": "ssl_invalid",
                    "category": "SSL/TLS",
                    "severity": "high",
                    "owasp": "A02:2021 Cryptographic Failures",
                    "evidence": {"request": "TLS handshake", "response": "Failed"},
                    "title_uz": "SSL yo'q",
                    "title_en": "Missing SSL",
                    "why_uz": "Xavfli",
                    "why_en": "Risky",
                    "fix_uz": "Certbot",
                    "fix_en": "Certbot",
                    "fix_code": "certbot",
                }
            ],
            "passed": [],
        }
        md = report_generator.generate_readme_report(sample, lang="uz")
        assert "Executive Summary" in md
        assert "Birinchi navbatda tuzating" in md
        assert "A02:2021 Cryptographic Failures" in md
        assert "Aktiv (egalik tasdiqlangan)" in md


class TestApiBackwardCompatibility:
    def test_endpoints_and_active_403_gate(self):
        fastapi_testclient = pytest.importorskip("fastapi.testclient")
        import main

        client = fastapi_testclient.TestClient(main.app)

        # /health
        r = client.get("/health")
        assert r.status_code == 200
        assert r.json()["status"] == "ok"
        assert "unsafe-inline" not in r.headers.get("Content-Security-Policy", "")

        # /api/scan-web active without verification -> 403
        with patch("scanner.socket.getaddrinfo", return_value=_fake_addrinfo("93.184.216.34", socket.AF_INET)):
            r_active = client.post("/api/scan-web", json={"target": "example.com", "mode": "active"})
            assert r_active.status_code == 403

        # /api/scan-file preserves legacy response shape
        r_file = client.post(
            "/api/scan-file",
            files={"file": ("config.txt", b"DEBUG=True\n", "text/plain")},
            data={"lang": "uz"},
        )
        assert r_file.status_code == 200
        body = r_file.json()
        assert "result" in body and "readme_md" in body
        assert body["result"]["scan_type"] == "file"

        # /api/scan-file rejects uploads over the size limit with 413
        too_big = b"a" * (main.MAX_FILE_SIZE_BYTES + 1)
        r_too_big = client.post(
            "/api/scan-file",
            files={"file": ("big.txt", too_big, "text/plain")},
            data={"lang": "uz"},
        )
        assert r_too_big.status_code == 413

        # /api/download-readme 1 MB cap
        r_big = client.post("/api/download-readme", json={"readme_md": "a" * (1024 * 1024 + 10)})
        assert r_big.status_code == 413


def test_index_static_links_are_versioned():
    """Static CSS/JS links carry ?v=<hash> so browsers drop stale cached copies."""
    from fastapi.testclient import TestClient

    import main

    html = TestClient(main.app).get("/").text
    assert f'/static/style.css?v={main.STATIC_VERSION}"' in html
    assert f'/static/app.js?v={main.STATIC_VERSION}"' in html
    assert 'href="/static/style.css"' not in html


def test_tts_disabled_without_key(monkeypatch):
    fastapi_testclient = pytest.importorskip("fastapi.testclient")
    import main

    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    client = fastapi_testclient.TestClient(main.app)
    assert client.get("/api/tts/status").json()["enabled"] is False
    assert client.post("/api/tts", json={"text": "Salom", "lang": "uz"}).status_code == 503


def test_tts_returns_wav_from_gemini(monkeypatch):
    fastapi_testclient = pytest.importorskip("fastapi.testclient")
    import base64
    import main
    import tts

    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    tts._cache.clear()
    fake_pcm = b"\x00\x01" * 100
    sent = {}

    class FakeResp:
        status_code = 200
        text = ""

        def json(self):
            return {"steps": [{"type": "model_output", "content": [{"type": "audio", "data": base64.b64encode(fake_pcm).decode()}]}]}

    def fake_post(url, json=None, headers=None, timeout=None):
        sent["url"], sent["body"], sent["headers"] = url, json, headers
        return FakeResp()

    monkeypatch.setattr(tts.requests, "post", fake_post)
    client = fastapi_testclient.TestClient(main.app)
    assert client.get("/api/tts/status").json()["enabled"] is True
    r = client.post("/api/tts", json={"text": "Salom dunyo", "lang": "uz"})
    assert r.status_code == 200
    assert r.headers["content-type"] == "audio/wav"
    assert r.content.startswith(b"RIFF") and r.content.endswith(fake_pcm)
    assert sent["headers"]["x-goog-api-key"] == "test-key"
    assert sent["body"]["input"][0]["content"][0]["text"] == "Salom dunyo"
    assert "media-src 'self' blob:" in r.headers["content-security-policy"]


def test_tts_falls_back_to_generate_content(monkeypatch):
    fastapi_testclient = pytest.importorskip("fastapi.testclient")
    import base64
    import main
    import tts

    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    tts._cache.clear()
    pcm = b"\x01\x02" * 50
    urls = []

    class Resp:
        def __init__(self, code, data):
            self.status_code, self._data, self.text = code, data, ""

        def json(self):
            return self._data

    def fake_post(url, json=None, headers=None, timeout=None):
        urls.append(url)
        if url.endswith("/interactions"):
            return Resp(404, {"error": {"status": "NOT_FOUND", "message": "model not found"}})
        return Resp(200, {"candidates": [{"content": {"parts": [{"inlineData": {"mimeType": "audio/L16;codec=pcm;rate=24000", "data": base64.b64encode(pcm).decode()}}]}}]})

    monkeypatch.setattr(tts.requests, "post", fake_post)
    client = fastapi_testclient.TestClient(main.app)
    r = client.post("/api/tts", json={"text": "Salom", "lang": "uz"})
    assert r.status_code == 200 and r.content.startswith(b"RIFF") and r.content.endswith(pcm)
    assert "gemini-2.5-flash-preview-tts:generateContent" in urls[-1]


def test_tts_status_reports_error_without_key_leak(monkeypatch):
    fastapi_testclient = pytest.importorskip("fastapi.testclient")
    import main
    import tts

    monkeypatch.setenv("GEMINI_API_KEY", "secret-key-123")
    tts._cache.clear()

    class Resp:
        status_code = 403
        text = ""

        def json(self):
            return {"error": {"status": "PERMISSION_DENIED", "message": "API key not valid"}}

    monkeypatch.setattr(tts.requests, "post", lambda *a, **k: Resp())
    client = fastapi_testclient.TestClient(main.app)
    assert client.post("/api/tts", json={"text": "Salom", "lang": "uz"}).status_code == 502
    err = client.get("/api/tts/status").json()["last_error"]
    assert "PERMISSION_DENIED" in err and "secret-key-123" not in err


def test_tts_uses_next_model_when_quota_is_used_up(monkeypatch):
    fastapi_testclient = pytest.importorskip("fastapi.testclient")
    import base64
    import main
    import tts

    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.delenv("GEMINI_TTS_MODEL", raising=False)
    tts._cache.clear()
    tts.working_path = ""
    models = []

    class Resp:
        def __init__(self, code, data):
            self.status_code, self._data, self.text = code, data, ""

        def json(self):
            return self._data

    def fake_post(url, json=None, headers=None, timeout=None):
        models.append(json.get("model"))
        if json.get("model") == tts.DEFAULT_MODEL:
            return Resp(429, {"error": {"status": "RESOURCE_EXHAUSTED", "message": "quota"}})
        return Resp(200, {"steps": [{"content": [{"type": "audio", "data": base64.b64encode(b"\x00\x01" * 10).decode()}]}]})

    monkeypatch.setattr(tts.requests, "post", fake_post)
    client = fastapi_testclient.TestClient(main.app)
    assert client.post("/api/tts", json={"text": "Salom", "lang": "uz"}).status_code == 200
    assert models == [tts.DEFAULT_MODEL, "gemini-3.8-flash-lite-tts"]
    assert client.get("/api/tts/status").json()["last_path"] == "gemini-3.8-flash-lite-tts"
