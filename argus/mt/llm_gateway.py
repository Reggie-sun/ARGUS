"""Per-tenant LLM Gateway Manager for ARGUS Route B (AURELIS Official + BYOK Custom Gateway).

Security invariants:
1. Per-tenant API keys are encrypted at rest with AES-256-GCM using a server-only
   master secret (`ARGUS_MT_KEY_ENC_SECRET`) and `tenant_id` bound as AEAD
   Associated Data (AAD) so ciphertext cannot be replayed across tenants.
2. Fail-closed: if no master encryption secret is configured, storing or
   decrypting tenant API keys is rejected (never falls back to plaintext or
   hardcoded keys).
3. `aurelis_managed` and `aurelis_user_key` modes pin `base_url` strictly to
   `https://aurelisapi.com/v1`.
4. `custom_byok` mode requires strict `https://`, rejects query/fragment/userinfo
   and private/loopback/metadata hosts via `validate_http_url_syntax()`, AND
   executes all outbound HTTP calls through ARGUS's DNS-pinned, zero-redirect
   SSRF-safe transport (`create_safe_async_client` + `safe_async_request`).
5. Raw API keys are NEVER logged, NEVER echoed in API responses, and redacted
   from all upstream error messages.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import time
from typing import Any
from urllib.parse import urlsplit

import httpx
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..security import (
    SecurityError,
    create_safe_async_client,
    redact_secrets,
    safe_async_request,
    validate_http_url_syntax,
)

AURELIS_CANONICAL_BASE_URL = "https://aurelisapi.com/v1"
AURELIS_DEFAULT_MODEL = "minimax/m4"
AURELIS_RECOMMENDED_MODELS: tuple[dict[str, str], ...] = (
    {"id": AURELIS_DEFAULT_MODEL, "label": "MiniMax M4（默认 · 中文研判与 JSON 稳定）"},
    {"id": "gpt-6.2-sol", "label": "GPT-6.2 Sol（快速结构化分析）"},
    {"id": "gpt-6.3-astra", "label": "GPT-6.3 Astra（深度趋势研判）"},
)

_CIPHER_VERSION = "v1"


class KeyEncryptionError(RuntimeError):
    """Raised when tenant API key encryption/decryption cannot be performed safely."""


def mask_api_key(raw_key: str) -> str:
    key = (raw_key or "").strip()
    if not key:
        return ""
    if len(key) <= 8:
        return "*" * len(key)
    prefix = key[:4] if key.startswith("sk-") else key[:3]
    return f"{prefix}...{key[-4:]}"


class TenantKeyCipher:
    """AES-256-GCM cipher binding each ciphertext cryptographically to its `tenant_id` via AAD."""

    def __init__(self, master_secret: str | None = None) -> None:
        raw = (
            master_secret
            if master_secret is not None
            else os.getenv("ARGUS_MT_KEY_ENC_SECRET", "").strip()
        )
        self._key: bytes | None = None
        if raw:
            if len(raw) < 16:
                raise KeyEncryptionError("ARGUS_MT_KEY_ENC_SECRET must be at least 16 characters")
            self._key = hashlib.sha256(f"argus-mt-llm-key:{raw}".encode("utf-8")).digest()

    @property
    def configured(self) -> bool:
        return self._key is not None

    def encrypt(self, tenant_id: str, plaintext: str) -> str:
        if self._key is None:
            raise KeyEncryptionError(
                "Server encryption secret (ARGUS_MT_KEY_ENC_SECRET) is not configured; cannot store tenant API keys"
            )
        tid = (tenant_id or "").strip()
        pt = (plaintext or "").strip()
        if not tid or not pt:
            raise KeyEncryptionError("Both tenant_id and api_key are required for encryption")
        nonce = os.urandom(12)
        aad = f"argus-mt:{tid}".encode("utf-8")
        ct = AESGCM(self._key).encrypt(nonce, pt.encode("utf-8"), aad)
        blob = base64.urlsafe_b64encode(nonce + ct).decode("ascii")
        return f"{_CIPHER_VERSION}:{blob}"

    def decrypt(self, tenant_id: str, token: str) -> str:
        if self._key is None:
            raise KeyEncryptionError("Server encryption secret is not configured")
        tid = (tenant_id or "").strip()
        if not tid or not token or not token.startswith(f"{_CIPHER_VERSION}:"):
            raise KeyEncryptionError("Invalid encrypted key envelope")
        try:
            raw = base64.urlsafe_b64decode(token.split(":", 1)[1].encode("ascii"))
            if len(raw) < 12 + 16:
                raise KeyEncryptionError("Truncated ciphertext")
            nonce, ct = raw[:12], raw[12:]
            aad = f"argus-mt:{tid}".encode("utf-8")
            pt = AESGCM(self._key).decrypt(nonce, ct, aad)
            return pt.decode("utf-8")
        except (ValueError, InvalidTag) as exc:
            raise KeyEncryptionError("Failed to decrypt tenant API key (tampered or wrong tenant)") from exc


def validate_byok_base_url(base_url: str) -> str:
    """Validate an OpenAI-compatible BYOK gateway URL strictly (HTTPS-only, public host, no query/creds)."""
    cleaned = (base_url or "").strip().rstrip("/")
    if not cleaned:
        raise ValueError("Custom gateway base_url is required")
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() != "https":
        raise ValueError("Custom gateway base_url must use https:// (plaintext http:// is forbidden)")
    if parsed.query or parsed.fragment:
        raise ValueError("Custom gateway base_url must not contain query parameters or fragments")
    if parsed.username or parsed.password:
        raise ValueError("Custom gateway base_url must not embed credentials")
    try:
        validate_http_url_syntax(cleaned)
    except SecurityError as exc:
        raise ValueError(f"Custom gateway URL blocked by SSRF policy: {exc}") from exc
    return cleaned


def normalize_gateway_config(
    *,
    mode: str,
    base_url: str,
    model: str,
) -> tuple[str, str]:
    """Return canonical `(base_url, model)` for the requested gateway mode."""
    clean_model = (model or "").strip()[:120]
    if mode == "aurelis_managed":
        # Platform managed trial tier always pins canonical origin AND platform default model
        # (prevents arbitrary model billing and auto-heals legacy saved managed rows).
        return AURELIS_CANONICAL_BASE_URL, AURELIS_DEFAULT_MODEL
    if mode == "aurelis_user_key":
        return AURELIS_CANONICAL_BASE_URL, clean_model or AURELIS_DEFAULT_MODEL
    if mode == "custom_byok":
        safe_url = validate_byok_base_url(base_url)
        if not clean_model:
            raise ValueError("Model name is required for custom BYOK gateway")
        return safe_url, clean_model
    raise ValueError(f"Unsupported LLM gateway mode: {mode!r}")


def _chat_completions_url(base_url: str) -> str:
    base = base_url.rstrip("/")
    if base.endswith("/chat/completions"):
        return base
    return f"{base}/chat/completions"


async def test_tenant_gateway_connection_async(
    *,
    mode: str,
    base_url: str,
    model: str,
    api_key: str,
    timeout_seconds: float = 10.0,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Run a minimal, SSRF-safe connectivity probe against the tenant's chosen gateway."""
    safe_base, safe_model = normalize_gateway_config(mode=mode, base_url=base_url, model=model)
    if not api_key:
        return {
            "ok": False,
            "mode": mode,
            "base_url": safe_base,
            "model": safe_model,
            "http_status": 0,
            "latency_ms": 0,
            "message": "未配置可用 API Key（若使用 AURELIS 托管额度请确认平台密钥已就绪，或填写你自己的 Key）",
        }

    endpoint = _chat_completions_url(safe_base)
    payload = {
        "model": safe_model,
        "messages": [{"role": "user", "content": "Reply with OK"}],
        "max_tokens": 8,
        "temperature": 0,
    }
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }

    t0 = time.monotonic()
    try:
        if transport is not None:
            async with httpx.AsyncClient(
                timeout=timeout_seconds,
                follow_redirects=False,
                trust_env=False,
                transport=transport,
            ) as client:
                resp = await client.post(endpoint, json=payload, headers=headers)
        else:
            async with create_safe_async_client(timeout=timeout_seconds, max_bytes=256_000) as client:
                resp = await safe_async_request(
                    client,
                    "POST",
                    endpoint,
                    headers=headers,
                    json=payload,
                    max_bytes=256_000,
                )
        latency_ms = int((time.monotonic() - t0) * 1000)
    except (SecurityError, httpx.HTTPError, Exception) as exc:
        latency_ms = int((time.monotonic() - t0) * 1000)
        safe_err = redact_secrets(str(exc)).replace(api_key, "[REDACTED]")[:180]
        return {
            "ok": False,
            "mode": mode,
            "base_url": safe_base,
            "model": safe_model,
            "http_status": 0,
            "latency_ms": latency_ms,
            "message": f"连接失败：{type(exc).__name__}: {safe_err}",
        }

    if resp.status_code == 200:
        try:
            body = resp.json()
            has_choices = isinstance(body, dict) and isinstance(body.get("choices"), list) and len(body["choices"]) > 0
        except ValueError:
            has_choices = False
        if has_choices:
            return {
                "ok": True,
                "mode": mode,
                "base_url": safe_base,
                "model": safe_model,
                "http_status": 200,
                "latency_ms": latency_ms,
                "message": f"网关连通正常（{safe_model}，耗时 {latency_ms}ms）",
            }
        return {
            "ok": False,
            "mode": mode,
            "base_url": safe_base,
            "model": safe_model,
            "http_status": 200,
            "latency_ms": latency_ms,
            "message": "网关返回 HTTP 200 但响应不是标准 OpenAI Chat Completions 格式",
        }

    snippet = redact_secrets(resp.text[:160]).replace(api_key, "[REDACTED]")
    extra_hint = ""
    if resp.status_code == 404 and mode == "custom_byok" and urlsplit(safe_base).path in {"", "/"}:
        extra_hint = f"（提示：多数 OpenAI 兼容网关需要以 /v1 结尾的 Base URL，如 {safe_base}/v1）"
    return {
        "ok": False,
        "mode": mode,
        "base_url": safe_base,
        "model": safe_model,
        "http_status": resp.status_code,
        "latency_ms": latency_ms,
        "message": f"网关返回 HTTP {resp.status_code}{extra_hint}: {snippet}",
    }


_TRAILING_JSON_FRAGMENT_RE = re.compile(
    r"^(?:[,:;\"'\-\d]|(?:null|true|false)(?:\b|[^A-Za-z0-9_]))",
    re.IGNORECASE,
)


def _parse_json_object_strict(raw_content: str) -> dict[str, Any] | None:
    """Parse a strict JSON object, tolerating <think> prefix or prose wrapper while rejecting truncated structures."""
    content = str(raw_content or "").strip()
    if not content:
        return None
    if content.startswith("<think>") and "</think>" in content:
        content = content.split("</think>", 1)[1].strip()
    if content.startswith("```"):
        lines = content.splitlines()
        if len(lines) >= 3 and lines[-1].strip().startswith("```"):
            content = "\n".join(lines[1:-1]).strip()
    try:
        parsed = json.loads(content)
        return parsed if isinstance(parsed, dict) else None
    except ValueError:
        pass

    # Reject truncated JSON arrays or broken top-level JSON syntax before attempting prose extraction
    if content.startswith("["):
        return None
    start = content.find("{")
    if start < 0:
        return None
    prefix = content[:start]
    if any(ch in prefix for ch in "{}[]"):
        return None
    try:
        obj, end = json.JSONDecoder().raw_decode(content, start)
    except ValueError:
        return None
    if not isinstance(obj, dict):
        return None
    trailing = content[end:].strip()
    if any(ch in trailing for ch in "{}[]") or '":' in trailing or _TRAILING_JSON_FRAGMENT_RE.match(trailing):
        return None
    return obj


async def complete_tenant_json_async(
    *,
    mode: str,
    base_url: str,
    model: str,
    api_key: str,
    system_prompt: str,
    user_prompt: str,
    max_tokens: int = 900,
    timeout_seconds: float = 15.0,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any] | None:
    """Invoke a tenant's configured OpenAI-compatible gateway safely and parse a JSON object."""
    if not api_key:
        return None
    try:
        safe_base, safe_model = normalize_gateway_config(mode=mode, base_url=base_url, model=model)
    except ValueError:
        return None

    endpoint = _chat_completions_url(safe_base)
    payload = {
        "model": safe_model,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "max_tokens": max(64, min(int(max_tokens), 2048)),
        "temperature": 0.2,
    }
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }

    try:
        if transport is not None:
            async with httpx.AsyncClient(
                timeout=timeout_seconds,
                follow_redirects=False,
                trust_env=False,
                transport=transport,
            ) as client:
                resp = await client.post(endpoint, json=payload, headers=headers)
        else:
            async with create_safe_async_client(timeout=timeout_seconds, max_bytes=512_000) as client:
                resp = await safe_async_request(
                    client,
                    "POST",
                    endpoint,
                    headers=headers,
                    json=payload,
                    max_bytes=512_000,
                )
        if resp.status_code != 200:
            return None
        body = resp.json()
        choices = body.get("choices") if isinstance(body, dict) else None
        if not isinstance(choices, list) or not choices:
            return None
        content = str((choices[0].get("message") or {}).get("content") or "").strip()
        return _parse_json_object_strict(content)
    except Exception:
        return None
