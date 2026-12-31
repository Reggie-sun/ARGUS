"""AURELIS browser-session introspection client for ARGUS Route B multi-tenant auth.

Security invariants:
1. Never copies or verifies AURELIS JWT signing keys locally; delegates live
   session validation to `GET /api/internal/argus/session` on loopback.
2. Zero positive authentication cache: every request verifies live against
   AURELIS so bans, logouts, and AuthVersion/SessionVersion revocations take
   immediate effect.
3. Strictly requires `credential_kind == "session"`; PATs and legacy tokens are
   rejected fail-closed.
4. `tenant_id` is derived exclusively from the authoritative AURELIS response;
   any client-supplied tenant/user headers are ignored.
"""

from __future__ import annotations

import ipaddress
import logging
import os
from typing import Protocol
from urllib.parse import urlsplit

import httpx
from fastapi import HTTPException, Request

from .models import AurelisSessionIdentity

logger = logging.getLogger(__name__)

DEFAULT_AURELIS_INTERNAL_URL = "http://127.0.0.1:3000"
INTERNAL_SECRET_HEADER = "X-Argus-Internal-Secret"


class SessionVerifier(Protocol):
    async def verify_bearer(self, bearer_token: str) -> AurelisSessionIdentity: ...


def extract_bearer_token(auth_header: str | None) -> str:
    raw = (auth_header or "").strip()
    if not raw:
        return ""
    parts = raw.split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return ""
    token = parts[1].strip()
    if not token or len(token) > 4096 or any(ch.isspace() for ch in token):
        return ""
    return token


def _is_loopback_host(hostname: str) -> bool:
    h = (hostname or "").strip().lower().strip("[]")
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _validate_internal_base_url(base_url: str, *, allow_non_loopback: bool = False, has_internal_secret: bool = False) -> str:
    cleaned = (base_url or "").strip().rstrip("/")
    parsed = urlsplit(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"Invalid AURELIS internal base URL: {base_url!r}")
    if not _is_loopback_host(parsed.hostname):
        if not (allow_non_loopback and has_internal_secret):
            raise ValueError(
                f"AURELIS internal base URL must target loopback unless allow_non_loopback=True with internal_secret: {base_url!r}"
            )
    return cleaned


def _derive_plan_tier(role: int, group: str) -> str:
    if int(role or 0) >= 10:
        return "admin"
    g = (group or "").strip().lower()
    if g and g not in {"default", "free"}:
        return "pro"
    return "standard"


class AurelisHttpSessionVerifier:
    """Live per-request session introspector against loopback AURELIS `new-api-unified`.

    Primary path: `GET /api/internal/argus/session` (dedicated browser-session-only endpoint).
    Zero-downtime fallback (strictly when internal endpoint returns 404 on an un-rebuilt live
    gateway): executes BOTH `GET /api/user/sessions` (strictly `accessTokenSessionRule`,
    rejecting every PAT & legacy token with 403) AND `GET /api/user/self` (authoritative
    user ID/status/role/group). Fails closed unless BOTH return 200 and an active `current`
    browser session is confirmed.
    """

    def __init__(
        self,
        *,
        internal_base_url: str | None = None,
        internal_secret: str | None = None,
        allow_non_loopback: bool = False,
        timeout_seconds: float = 3.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        raw_url = internal_base_url or os.getenv("ARGUS_AURELIS_INTERNAL_URL", DEFAULT_AURELIS_INTERNAL_URL)
        self.internal_secret = (
            internal_secret
            if internal_secret is not None
            else os.getenv("ARGUS_INTERNAL_AUTH_SECRET", "").strip()
        )
        self.internal_base_url = _validate_internal_base_url(
            raw_url,
            allow_non_loopback=allow_non_loopback,
            has_internal_secret=bool(self.internal_secret),
        )
        self.timeout_seconds = max(0.5, min(float(timeout_seconds), 15.0))
        self._transport = transport

    async def _verify_via_session_and_self(
        self,
        client: httpx.AsyncClient,
        bearer_token: str,
    ) -> AurelisSessionIdentity:
        headers = {
            "Authorization": f"Bearer {bearer_token}",
            "Accept": "application/json",
        }
        # Step 1: Prove live browser login session via session-only `/api/user/sessions` (rejects ALL PATs!)
        sess_resp = await client.get(f"{self.internal_base_url}/api/user/sessions", headers=headers)
        if sess_resp.status_code == 401:
            raise HTTPException(status_code=401, detail="AURELIS session expired or revoked")
        if sess_resp.status_code == 403:
            raise HTTPException(status_code=403, detail="Browser login session required (PAT not permitted)")
        if sess_resp.status_code != 200:
            raise HTTPException(status_code=503, detail="AURELIS session verification error")
        try:
            sess_body = sess_resp.json()
        except ValueError as exc:
            raise HTTPException(status_code=503, detail="Malformed AURELIS sessions payload") from exc
        if not isinstance(sess_body, dict) or sess_body.get("success") is not True:
            raise HTTPException(status_code=401, detail="Invalid AURELIS session list")
        sessions = sess_body.get("data")
        if not isinstance(sessions, list):
            raise HTTPException(status_code=403, detail="Browser login session required")
        current_sid = ""
        for s in sessions:
            if isinstance(s, dict) and s.get("current") is True and str(s.get("sid") or "").strip():
                current_sid = str(s["sid"]).strip()
                break
        if not current_sid:
            raise HTTPException(status_code=403, detail="No active current browser session confirmed")

        # Step 2: Load authoritative user identity & status via `/api/user/self`
        self_resp = await client.get(f"{self.internal_base_url}/api/user/self", headers=headers)
        if self_resp.status_code == 401:
            raise HTTPException(status_code=401, detail="AURELIS session expired or revoked")
        if self_resp.status_code == 403:
            raise HTTPException(status_code=403, detail="Browser login session required")
        if self_resp.status_code != 200:
            raise HTTPException(status_code=503, detail="AURELIS user profile verification error")
        try:
            self_body = self_resp.json()
        except ValueError as exc:
            raise HTTPException(status_code=503, detail="Malformed AURELIS user payload") from exc
        if not isinstance(self_body, dict) or self_body.get("success") is not True:
            raise HTTPException(status_code=401, detail="Invalid AURELIS user response")
        user_data = self_body.get("data")
        if not isinstance(user_data, dict):
            raise HTTPException(status_code=401, detail="Invalid AURELIS user payload")
        try:
            status_val = int(user_data.get("status", 0))
            uid = int(user_data.get("id") or 0)
            role = int(user_data.get("role") or 1)
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=503, detail="Malformed AURELIS user numeric fields") from exc
        if status_val != 1:
            raise HTTPException(status_code=401, detail="AURELIS user disabled")
        group = str(user_data.get("group") or "default").strip() or "default"
        try:
            return AurelisSessionIdentity(
                user_id=uid,
                tenant_id=f"personal:{uid}",
                username=str(user_data.get("username") or "").strip(),
                display_name=str(user_data.get("display_name") or "").strip(),
                role=role,
                group=group,
                plan_tier=_derive_plan_tier(role, group),  # type: ignore[arg-type]
                session_id=current_sid,
                credential_kind="session",
            )
        except Exception as exc:
            raise HTTPException(status_code=503, detail="Incomplete AURELIS user identity") from exc

    async def verify_bearer(self, bearer_token: str) -> AurelisSessionIdentity:
        if not bearer_token:
            raise HTTPException(status_code=401, detail="Authentication required (AURELIS browser session)")

        headers = {
            "Authorization": f"Bearer {bearer_token}",
            "Accept": "application/json",
        }
        if self.internal_secret:
            headers[INTERNAL_SECRET_HEADER] = self.internal_secret

        url = f"{self.internal_base_url}/api/internal/argus/session"
        try:
            async with httpx.AsyncClient(
                timeout=self.timeout_seconds,
                follow_redirects=False,
                trust_env=False,
                transport=self._transport,
            ) as client:
                resp = await client.get(url, headers=headers)
                if resp.status_code == 404:
                    return await self._verify_via_session_and_self(client, bearer_token)
        except HTTPException:
            raise
        except httpx.HTTPError as exc:
            logger.warning("AURELIS session introspection failed: %s", type(exc).__name__)
            raise HTTPException(status_code=503, detail="AURELIS auth verification unavailable") from exc

        if resp.status_code == 401:
            raise HTTPException(status_code=401, detail="AURELIS session expired or revoked")
        if resp.status_code == 403:
            raise HTTPException(status_code=403, detail="Browser login session required (PAT not permitted)")
        if resp.status_code != 200:
            raise HTTPException(status_code=503, detail="AURELIS auth verification error")

        try:
            body = resp.json()
        except ValueError as exc:
            raise HTTPException(status_code=503, detail="Malformed AURELIS auth payload") from exc

        if not isinstance(body, dict) or body.get("success") is not True or not isinstance(body.get("data"), dict):
            raise HTTPException(status_code=401, detail="Invalid AURELIS session response")

        data = body["data"]
        if data.get("credential_kind") != "session":
            raise HTTPException(status_code=403, detail="Browser login session required")

        try:
            return AurelisSessionIdentity.model_validate(data)
        except Exception as exc:
            raise HTTPException(status_code=503, detail="Incomplete AURELIS session identity") from exc


async def require_aurelis_session(request: Request, verifier: SessionVerifier) -> AurelisSessionIdentity:
    """FastAPI helper that enforces live AURELIS session verification on every private request."""
    token = extract_bearer_token(request.headers.get("Authorization"))
    if not token:
        raise HTTPException(status_code=401, detail="Missing AURELIS Bearer session token")
    return await verifier.verify_bearer(token)
