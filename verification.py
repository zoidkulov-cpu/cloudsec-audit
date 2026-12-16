"""
CloudSec Audit — Stateless Domain Ownership Verification (Stage 2).

Uses HMAC-SHA256 derived from SECRET_KEY to issue:
1. Per-domain 24-hex-char verification tokens (for DNS TXT or /.well-known/cloudsec-verify.txt)
2. 24-hour signed verification proofs gating active security diagnostics.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import time
from typing import Any

import dns.exception
import dns.resolver
import requests

from scanner import SSRFError, safe_get

logger = logging.getLogger("cloudsec_audit.verification")

VERIFICATION_TTL_SECONDS = 24 * 60 * 60  # 24 hours
DNS_PREFIX = "cloudsec-verify="
WELL_KNOWN_PATH = "/.well-known/cloudsec-verify.txt"

_DEV_FALLBACK_KEY: str | None = None


def get_secret_key() -> str:
    """Return SECRET_KEY from environment or generate a one-time dev fallback with a warning."""
    global _DEV_FALLBACK_KEY
    env_key = os.environ.get("SECRET_KEY", "").strip()
    if env_key:
        return env_key
    if _DEV_FALLBACK_KEY is None:
        _DEV_FALLBACK_KEY = secrets.token_hex(32)
        logger.warning(
            "SECRET_KEY muhit o'zgaruvchisi o'rnatilmagan! Dev uchun vaqtinchalik tasodifiy kalit yaratildi. "
            "Production (Render.com) da SECRET_KEY ni Environment Variables ga qo'shing."
        )
    return _DEV_FALLBACK_KEY


def generate_domain_token(domain: str, secret_key: str | None = None) -> str:
    """Compute stateless HMAC-SHA256(SECRET_KEY, domain) hex truncated to 24 characters."""
    key = (secret_key if secret_key is not None else get_secret_key()).encode("utf-8")
    msg = domain.strip().lower().encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()[:24]


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def create_verification_proof(
    domain: str,
    secret_key: str | None = None,
    ttl_seconds: int = VERIFICATION_TTL_SECONDS,
) -> str:
    """Create a 24-hour signed stateless verification proof token for a verified domain."""
    key = (secret_key if secret_key is not None else get_secret_key()).encode("utf-8")
    payload = {
        "domain": domain.strip().lower(),
        "exp": int(time.time()) + ttl_seconds,
    }
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig = hmac.new(key, payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{payload_b64}.{sig}"


def verify_verification_proof(
    proof: str | None,
    expected_domain: str,
    secret_key: str | None = None,
) -> bool:
    """Verify HMAC signature, domain binding, and expiration of a verification proof token."""
    if not proof or "." not in proof:
        return False
    try:
        payload_b64, sig = proof.split(".", 1)
        key = (secret_key if secret_key is not None else get_secret_key()).encode("utf-8")
        expected_sig = hmac.new(key, payload_b64.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return False
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        if payload.get("domain") != expected_domain.strip().lower():
            return False
        if int(payload.get("exp", 0)) <= int(time.time()):
            return False
        return True
    except Exception:
        return False


def check_domain_ownership(domain: str, expected_token: str) -> dict[str, Any]:
    """Check domain ownership via DNS TXT record OR /.well-known/cloudsec-verify.txt."""
    expected_txt = f"{DNS_PREFIX}{expected_token}"

    # Method 1: DNS TXT on the domain
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 4.0
        resolver.lifetime = 6.0
        answers = resolver.resolve(domain, "TXT")
        for rdata in answers:
            txt_val = b"".join(rdata.strings).decode("utf-8", errors="ignore").strip()
            if txt_val == expected_txt:
                return {"verified": True, "method": "dns_txt"}
    except dns.exception.DNSException:
        pass

    # Method 2: HTTPS /.well-known/cloudsec-verify.txt via safe_get
    try:
        resp = safe_get(
            f"https://{domain}{WELL_KNOWN_PATH}",
            method="GET",
            timeout=5.0,
            max_bytes=4096,
        )
        if resp.status_code == 200 and resp.text.strip() == expected_token:
            return {"verified": True, "method": "well_known_file"}
    except (requests.RequestException, SSRFError, ValueError):
        pass

    return {"verified": False, "method": None}
