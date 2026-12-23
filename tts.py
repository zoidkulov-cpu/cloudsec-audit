"""Gemini text-to-speech for reading findings aloud (optional).

Enabled only when the GEMINI_API_KEY environment variable is set (e.g. in Render > Environment).
Without it, the site keeps using the browser's own voice.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import os
import time
from collections import OrderedDict

import requests

logger = logging.getLogger("cloudsec.tts")

GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/interactions"
LEGACY_URL = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
DEFAULT_MODEL = "gemini-3.8-flash-tts"
# Each model has its own free daily quota, so when one is used up the next one is tried.
EXTRA_MODELS = ("gemini-3.8-flash-lite-tts", "gemini-3.1-flash-tts-preview")
LEGACY_MODELS = ("gemini-2.5-flash-preview-tts", "gemini-2.5-pro-preview-tts")
DEFAULT_VOICE = "Sulafat"  # warm voice; "Kore" (used before) sounds firm and flat
MAX_TEXT_CHARS = 1200
CACHE_SIZE = 200

_NATURAL = (
    "Speak naturally in {lang}, like a friendly person explaining something to a friend: "
    "warm, relaxed and conversational, at a normal unhurried speaking pace, with natural intonation and short pauses "
    "between sentences. Do not sound robotic or like a news announcer."
)
_LANG_NAME = {"uz": "Uzbek", "ru": "Russian", "en": "English"}
_STYLE = {k: _NATURAL.format(lang=v) for k, v in _LANG_NAME.items()}
_SAY = {k: f"Say naturally and warmly in {v}, like a friendly person talking" for k, v in _LANG_NAME.items()}

_cache: "OrderedDict[str, bytes]" = OrderedDict()
working_path = ""  # method that last produced audio
last_path = ""
last_ms = 0
last_error = ""  # short, key-free description of the most recent Gemini failure (shown in /api/tts/status)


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

    style = _STYLE.get(lang, _STYLE["en"])
    errors = []
    global working_path, last_path, last_ms
    started = time.monotonic()
    attempts = [(model, lambda: _try_interactions(api_key, model, voice, text, style, errors))]
    for extra in EXTRA_MODELS:
        if extra != model:
            attempts.append((extra, lambda m=extra: _try_interactions(api_key, m, voice, text, style, errors)))
    for legacy in LEGACY_MODELS:
        attempts.append((legacy, lambda m=legacy: _try_generate_content(api_key, m, voice, text, lang, errors)))
    # Try the method that worked last time first, so a failing method doesn't cost a round trip every call.
    attempts.sort(key=lambda a: 0 if a[0] == working_path else 1)
    audio = b""
    for name, attempt in attempts:
        audio = attempt()
        if audio:
            working_path = name
            break
    last_path = working_path if audio else ""
    last_ms = int((time.monotonic() - started) * 1000)
    global last_error
    if not audio:
        last_error = " | ".join(errors)[:600]
        logger.warning("Gemini TTS failed: %s", last_error)
        raise TTSError("failed")
    last_error = ""

    if not audio.startswith(b"RIFF"):
        audio = _pcm_to_wav(audio)
    _cache_put(key, audio)
    return audio


def _error_text(resp) -> str:
    try:
        err = resp.json().get("error", {})
        return f"{err.get('status') or ''} {err.get('message') or ''}".strip()[:200]
    except (ValueError, AttributeError):
        return (resp.text or "")[:200]


def _post(url: str, api_key: str, body: dict, label: str, errors: list) -> bytes:
    try:
        resp = requests.post(
            url,
            json=body,
            headers={"x-goog-api-key": api_key, "Content-Type": "application/json"},
            timeout=40,
        )
    except requests.RequestException as exc:
        errors.append(f"{label}: network {type(exc).__name__}")
        return b""
    if resp.status_code != 200:
        errors.append(f"{label}: HTTP {resp.status_code} {_error_text(resp)}")
        return b""
    try:
        b64 = _find_audio(resp.json())
        return base64.b64decode(b64) if b64 else b""
    except (ValueError, TypeError):
        errors.append(f"{label}: bad response")
        return b""


def _try_interactions(api_key, model, voice, text, style, errors) -> bytes:
    body = {
        "model": model,
        "input": [
            {
                "type": "user_input",
                "content": [{"type": "text", "text": text, "speech_metadata": {"style": style}}],
            }
        ],
        "response_format": {"type": "audio", "mime_type": "audio/wav"},
        "generation_config": {"speech_config": [{"voice": voice}]},
    }
    audio = _post(GEMINI_URL, api_key, body, model, errors)
    if not audio and errors and "HTTP 400" in errors[-1]:
        # Retry once with the minimal documented shape.
        body["input"][0]["content"] = [{"type": "text", "text": text}]
        body["response_format"] = {"type": "audio"}
        audio = _post(GEMINI_URL, api_key, body, model + " (plain)", errors)
    return audio


def _try_generate_content(api_key, model, voice, text, lang, errors) -> bytes:
    body = {
        "contents": [{"parts": [{"text": f"{_SAY.get(lang, _SAY['en'])}: {text}"}]}],
        "generationConfig": {
            "responseModalities": ["AUDIO"],
            "speechConfig": {"voiceConfig": {"prebuiltVoiceConfig": {"voiceName": voice}}},
        },
    }
    return _post(LEGACY_URL.format(model=model), api_key, body, model, errors)


def _pcm_to_wav(pcm: bytes, rate: int = 24000) -> bytes:
    """Wrap raw 16-bit mono PCM in a WAV header."""
    import struct

    header = b"RIFF" + struct.pack("<I", 36 + len(pcm)) + b"WAVEfmt "
    header += struct.pack("<IHHIIHH", 16, 1, 1, rate, rate * 2, 2, 16)
    header += b"data" + struct.pack("<I", len(pcm))
    return header + pcm
