"""Gemini text-to-speech for reading findings aloud (optional).

Enabled only when the GEMINI_API_KEY environment variable is set (e.g. in Render > Environment).
Without it, the site keeps using the browser's own voice.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import os
from collections import OrderedDict

import requests

logger = logging.getLogger("cloudsec.tts")

GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/interactions"
DEFAULT_MODEL = "gemini-3.8-flash-lite-tts"
DEFAULT_VOICE = "Kore"
MAX_TEXT_CHARS = 1200
CACHE_SIZE = 200

_STYLE = {
    "uz": "Read this in Uzbek, calmly and clearly, like a friendly security teacher.",
    "ru": "Read this in Russian, calmly and clearly, like a friendly security teacher.",
    "en": "Read this in English, calmly and clearly, like a friendly security teacher.",
}

_cache: "OrderedDict[str, bytes]" = OrderedDict()


class TTSError(Exception):
    pass


def is_enabled() -> bool:
    return bool(os.environ.get("GEMINI_API_KEY", "").strip())


def _cache_get(key: str) -> bytes | None:
    audio = _cache.get(key)
    if audio is not None:
        _cache.move_to_end(key)
    return audio


def _cache_put(key: str, audio: bytes) -> None:
    _cache[key] = audio
    _cache.move_to_end(key)
    while len(_cache) > CACHE_SIZE:
        _cache.popitem(last=False)


def _find_audio(obj) -> str | None:
    """Return the first base64 audio string in the response (steps[].content[].data)."""
    if isinstance(obj, dict):
        if isinstance(obj.get("data"), str) and (
            obj.get("type") == "audio" or "audio" in str(obj.get("mime_type", obj.get("mimeType", "")))
        ):
            return obj["data"]
        for value in obj.values():
            found = _find_audio(value)
            if found:
                return found
    elif isinstance(obj, list):
        for value in obj:
            found = _find_audio(value)
            if found:
                return found
    return None


def synthesize(text: str, lang: str) -> bytes:
    """Return WAV audio bytes for the text. Raises TTSError on any failure."""
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        raise TTSError("disabled")
    text = " ".join(str(text).split())[:MAX_TEXT_CHARS]
    if not text:
        raise TTSError("empty")

    model = os.environ.get("GEMINI_TTS_MODEL", DEFAULT_MODEL).strip() or DEFAULT_MODEL
    voice = os.environ.get("GEMINI_TTS_VOICE", DEFAULT_VOICE).strip() or DEFAULT_VOICE
    key = hashlib.sha256(f"{model}|{voice}|{lang}|{text}".encode("utf-8")).hexdigest()
    cached = _cache_get(key)
    if cached is not None:
        return cached

    body = {
        "model": model,
        "input": [
            {
                "type": "user_input",
                "content": [
                    {
                        "type": "text",
                        "text": text,
                        "speech_metadata": {"style": _STYLE.get(lang, _STYLE["en"])},
                    }
                ],
            }
        ],
        "response_format": {"type": "audio", "mime_type": "audio/wav"},
        "generation_config": {"speech_config": [{"voice": voice}]},
    }
    try:
        resp = requests.post(
            GEMINI_URL,
            json=body,
            headers={"x-goog-api-key": api_key, "Content-Type": "application/json"},
            timeout=40,
        )
    except requests.RequestException as exc:
        logger.warning("Gemini TTS request failed: %s", type(exc).__name__)
        raise TTSError("network") from exc

    if resp.status_code != 200:
        logger.warning("Gemini TTS returned HTTP %s: %s", resp.status_code, resp.text[:300])
        raise TTSError(f"http {resp.status_code}")

    try:
        b64 = _find_audio(resp.json())
        audio = base64.b64decode(b64) if b64 else b""
    except (ValueError, TypeError) as exc:
        raise TTSError("bad response") from exc
    if not audio:
        raise TTSError("no audio")

    if not audio.startswith(b"RIFF"):
        audio = _pcm_to_wav(audio)
    _cache_put(key, audio)
    return audio


def _pcm_to_wav(pcm: bytes, rate: int = 24000) -> bytes:
    """Wrap raw 16-bit mono PCM in a WAV header."""
    import struct

    header = b"RIFF" + struct.pack("<I", 36 + len(pcm)) + b"WAVEfmt "
    header += struct.pack("<IHHIIHH", 16, 1, 1, rate, rate * 2, 2, 16)
    header += b"data" + struct.pack("<I", len(pcm))
    return header + pcm
