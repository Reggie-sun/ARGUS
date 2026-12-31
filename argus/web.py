"""ARGUS Web / PWA Visual Intelligence Command Center & REST API (FastAPI)."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fastapi import FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .analytics import (
    _matches_filters,
    build_analytics_overview,
    build_entity_timeline,
    build_holo_scene_data,
    classify_item_dimensions,
    matches_lens_criteria,
    parse_natural_language_lens,
    serialize_item_summary,
)
from .config import Settings
from .doc_profile import (
    DocumentExtractionError,
    MAX_PERSONAL_DOC_BYTES,
    extract_work_context_from_document,
)
from .i18n import detect_request_language, normalize_language
from .intelligence import (
    _extract_repo_slug,
    _is_commit_default_branch,
    compute_synthesis_cache_key,
    explain_score_breakdown,
    find_releases_after_commit,
    find_tracked_commits_for_release,
    synthesize_brief_fallback_from_sections,
    synthesize_overall_judgment_and_trends,
)
from .models import LensCriteria, ProfileTopic, SavedLens, UserWorkContext, utc_now
from .models import LensCriteria, ProfileTopic, UserProfile
from .pipeline import Pipeline
from .security import harden_process, redact_secrets
from .voice import (
    ALLOWED_VOICES,
    ALLOWED_VOICES_META,
    detect_host_endpoints,
    ensure_mobile_voice_token,
    generate_qr_svg_data_uri,
    normalize_voice_engine,
    normalize_voice_name,
    normalize_voice_rate,
    rotate_mobile_voice_token,
)

logger = logging.getLogger(__name__)

STATIC_DIR = Path(__file__).resolve().parent / "static"
ASSET_VERSION = "20261230-49"

PWA_MANIFEST = {
    "id": "/",
    "name": "ARGUS 全球个人情报指挥台",
    "short_name": "ARGUS",
    "start_url": "/",
    "display": "standalone",
    "background_color": "#0B0F17",
    "theme_color": "#0B0F17",
    "description": "个人全球开源与 AI 情报态势指挥台、可追溯证据审查、历史记忆与推送工作台",
    "icons": [
        {"src": "/static/favicon.svg", "sizes": "any", "type": "image/svg+xml"},
        {"src": "/static/icon-192.png", "sizes": "192x192", "type": "image/png"},
        {"src": "/static/icon-512.png", "sizes": "512x512", "type": "image/png"},
    ],
}

# Only cache versioned static assets — NEVER cache /api/* personal intelligence or Outbox responses.
SERVICE_WORKER_JS = f"""
const CACHE_NAME = 'argus-static-{ASSET_VERSION}';
const STATIC_ASSETS = [
  '/static/styles.css?v={ASSET_VERSION}',
  '/static/i18n.js?v={ASSET_VERSION}',
  '/static/app.js?v={ASSET_VERSION}',
  '/static/jarvis3d.js?v={ASSET_VERSION}',
  '/static/vendor/echarts.min.js?v=5.6.0',
  '/static/vendor/three.min.js?v=0.170.0',
  '/static/favicon.svg'
];

self.addEventListener('install', (e) => {{
  e.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(STATIC_ASSETS)).catch(() => undefined)
  );
  self.skipWaiting();
}});

self.addEventListener('activate', (e) => {{
  e.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))
    ).then(() => self.clients.claim())
  );
}});

self.addEventListener('fetch', (e) => {{
  if (e.request.method !== 'GET') return;
  const url = new URL(e.request.url);
  if (url.origin !== self.location.origin || !url.pathname.startsWith('/static/')) {{
    return;
  }}
  e.respondWith(
    caches.match(e.request).then((cached) => cached || fetch(e.request))
  );
}});
""".strip()

CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "media-src 'self' blob:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'"
)

MOBILE_PWA_MANIFEST = {
    "id": "/mobile",
    "name": "ARGUS 贾维斯语音伴侣",
    "short_name": "ARGUS 语音",
    "start_url": "/mobile",
    "display": "standalone",
    "background_color": "#060B14",
    "theme_color": "#060B14",
    "description": "ARGUS 手机端实时中文语音播报伴侣",
    "icons": [
        {"src": "/static/favicon.svg", "sizes": "any", "type": "image/svg+xml"},
        {"src": "/static/icon-192.png", "sizes": "192x192", "type": "image/png"},
        {"src": "/static/icon-512.png", "sizes": "512x512", "type": "image/png"},
    ],
}

_MOBILE_COOKIE_NAME = "argus_mobile_sid"
_OPERATOR_COOKIE_NAME = "argus_op_session"
_SAFE_AUDIO_FILE_RE = re.compile(r"^voice-[a-f0-9]{20}\.mp3$")
_MOBILE_AUDIO_PATH_RE = re.compile(r"^/api/voice/broadcasts/vb-[a-f0-9]{12}/audio$")


class OperatorLoginRequest(BaseModel):
    token: str = Field(..., min_length=1, max_length=256)


class FeedbackRequest(BaseModel):
    label: str
    note: str = ""


class MobileFeedbackRequest(BaseModel):
    item_id: str = Field(default="", max_length=80)
    broadcast_id: str = Field(default="", max_length=80)
    label: str = Field(..., min_length=1, max_length=32)
    note: str = Field(default="", max_length=240)


class BackfillRequest(BaseModel):
    batch_size: int = Field(default=8, ge=1, le=25)
    daily_call_cap: int = Field(default=80, ge=1, le=200)


class ReclusterRequest(BaseModel):
    limit: int = Field(default=240, ge=10, le=500)


class TrialPromoteRequest(BaseModel):
    max_promote: int = Field(default=3, ge=1, le=6)
    min_quality: float = Field(default=8.5, ge=5.0, le=10.0)


class TopicUpsertRequest(BaseModel):
    id: str = Field(..., min_length=1, max_length=64)
    name: str = Field(..., min_length=1, max_length=120)
    keywords: list[str] = Field(default_factory=list)
    weight: float = Field(default=1.2, ge=0.0, le=3.0)
    enabled: bool = True


class MutedKeywordsRequest(BaseModel):
    muted_keywords: list[str] = Field(default_factory=list, max_length=120)
    muted_sources: list[str] | None = Field(default=None, max_length=80)


class WorkContextRequest(BaseModel):
    role_title: str = Field(default="", max_length=120)
    current_projects: str = Field(default="", max_length=1200)
    specific_focus: str = Field(default="", max_length=1600)
    current_goals: str = Field(default="", max_length=1200)
    focus_entities: list[str] | str = Field(default_factory=list)
    constraints_or_risks: str = Field(default="", max_length=800)
    source_doc_name: str = Field(default="", max_length=120)


class SynthesisRefreshRequest(BaseModel):
    scope: str = Field(default="signal", max_length=32)
    hours_ago: int | None = Field(default=24, ge=1, le=720)
    unread_only: bool = False
    use_llm: bool = True
    lang: str | None = Field(default=None, max_length=16)


class MuteSourceRequest(BaseModel):
    source: str = Field(..., min_length=1, max_length=160)
    mute: bool = True


class MuteKeywordRequest(BaseModel):
    keyword: str = Field(..., min_length=1, max_length=80)
    mute: bool = True


class AskHistoryTurn(BaseModel):
    role: str = Field(..., min_length=1, max_length=16)
    content: str = Field(..., min_length=1, max_length=2000)


class AskRequest(BaseModel):
    question: str = Field(..., min_length=2, max_length=500)
    history: list[AskHistoryTurn] = Field(default_factory=list, max_length=10)
    lang: str | None = Field(default=None, max_length=16)


class BriefingGenerateRequest(BaseModel):
    kind: str = Field(default="daily", max_length=16)
    days: int | None = Field(default=None, ge=1, le=31)
    enqueue_delivery: bool = False
    lang: str | None = Field(default=None, max_length=16)


class DeliverySettingsRequest(BaseModel):
    language: str | None = None
    timezone: str | None = None
    p0_threshold: float | None = Field(default=None, ge=0.0, le=10.0)
    p1_threshold: float | None = Field(default=None, ge=0.0, le=10.0)
    p2_threshold: float | None = Field(default=None, ge=0.0, le=10.0)
    quiet_hours_start: str | None = None
    quiet_hours_end: str | None = None
    p0_bypass_quiet_hours: bool | None = None
    max_pushes_per_hour: int | None = Field(default=None, ge=1, le=120)
    max_pushes_per_day: int | None = Field(default=None, ge=1, le=500)
    ntfy_base_url: str | None = None
    ntfy_topic: str | None = None
    webhook_url: str | None = None
    daily_brief_hours: list[int] | None = None
    weekly_brief_weekday: int | None = Field(default=None, ge=0, le=6)
    weekly_brief_hour: int | None = Field(default=None, ge=0, le=23)
    hunter_daily_hour: int | None = Field(default=None, ge=0, le=23)
    backup_daily_hour: int | None = Field(default=None, ge=0, le=23)
    apprise_urls_text: str | None = None
    ntfy_auth: str | None = None
    reddit_client_id: str | None = None
    reddit_client_secret: str | None = None
    voice_enabled: bool | None = None
    voice_engine: str | None = None
    voice_name: str | None = None
    voice_rate: str | None = None
    voice_address_title: str | None = None
    voice_auto_on_collect: bool | None = None
    voice_min_tier: str | None = None
    mobile_public_base_url: str | None = None
    tailscale_allowed_login: str | None = None
    daily_llm_call_cap: int | None = Field(default=None, ge=0, le=1000)
    llm_provider: str | None = Field(default=None, max_length=24)
    agy_model: str | None = Field(default=None, max_length=80)
    agy_fallback_to_aurelis: bool | None = None


class LensParseRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=300)
    lang: str | None = Field(default=None, max_length=16)


class LensUpsertRequest(BaseModel):
    lens_id: str = Field(default="", max_length=64)
    name: str = Field(..., min_length=1, max_length=60)
    description: str = Field(default="", max_length=240)
    criteria: LensCriteria = Field(default_factory=LensCriteria)
    voice_auto_broadcast: bool = False
    pinned: bool = True


class LensVoiceToggleRequest(BaseModel):
    enabled: bool = True


class MobilePairIssueRequest(BaseModel):
    device_label: str = Field(default="手机语音伴侣", max_length=60)
    ttl_seconds: int = Field(default=120, ge=30, le=300)
    endpoint_id: str = Field(default="", max_length=64)
    lang: str | None = Field(default=None, max_length=16)


class MobileSessionExchangeRequest(BaseModel):
    pair_code: str = Field(..., min_length=16, max_length=128)


class VoiceSpeakRequest(BaseModel):
    item_id: str = Field(default="", max_length=80)
    brief_id: str = Field(default="", max_length=80)
    lens_id: str = Field(default="", max_length=64)
    criteria: LensCriteria | None = None
    max_items: int = Field(default=5, ge=1, le=8)
    lang: str | None = Field(default=None, max_length=16)


class ResearchRequest(BaseModel):
    topic: str = ""
    item_id: str = ""
    lang: str | None = Field(default=None, max_length=16)


class HuntRequest(BaseModel):
    query: str = ""
    lang: str | None = Field(default=None, max_length=16)


class CandidateStatusRequest(BaseModel):
    status: str


class ReadStateRequest(BaseModel):
    read: bool = True


class BatchReadRequest(BaseModel):
    item_ids: list[str] = Field(default_factory=list, max_length=200)
    read: bool = True


class ManualSourceRequest(BaseModel):
    kind: str = Field(..., min_length=2, max_length=40)
    name: str = Field(default="", max_length=160)
    target: str = Field(..., min_length=2, max_length=1000)
    tags: list[str] = Field(default_factory=list)


def _is_allowed_origin(header_val: str, request: Request, *, effective_scheme: str | None = None) -> bool:
    try:
        parsed = urlsplit(header_val.strip())
    except ValueError:
        return False
    hdr_scheme = parsed.scheme.lower()
    if hdr_scheme not in {"http", "https"} or not parsed.hostname:
        return False
    req_scheme = (effective_scheme or request.url.scheme or "http").lower()
    if hdr_scheme != req_scheme:
        return False
    req_host = (request.url.hostname or "").rstrip(".").lower()
    hdr_host = parsed.hostname.rstrip(".").lower()
    if not req_host:
        return False
    loopbacks = {"127.0.0.1", "localhost", "::1"}
    if req_host in loopbacks:
        if hdr_host not in loopbacks:
            return False
    elif hdr_host != req_host:
        return False
    req_port = request.url.port or (443 if req_scheme == "https" else 80)
    hdr_port = parsed.port or (443 if hdr_scheme == "https" else 80)
    return hdr_port == req_port


def _operator_cookie_signature(expected_token: str) -> str:
    return hmac.new(
        expected_token.encode("utf-8"),
        b"argus-operator-session-v1",
        hashlib.sha256,
    ).hexdigest()


def _is_operator_login_public_path(method: str, path: str) -> bool:
    if method == "GET" and path in {
        "/",
        "/robots.txt",
        "/favicon.ico",
        "/healthz",
        "/static/login.js",
        "/static/styles.css",
        "/static/favicon.svg",
        "/static/apple-touch-icon.png",
    }:
        return True
    if method == "GET" and path.startswith("/static/fonts/"):
        return True
    if method == "POST" and path in {"/api/auth/login", "/api/auth/logout"}:
        return True
    return False


def _is_mobile_public_path(method: str, path: str) -> bool:
    if method == "GET" and path in {"/mobile", "/robots.txt", "/manifest-mobile.json", "/favicon.ico", "/healthz"}:
        return True
    if method == "GET" and (
        path.startswith("/static/mobile.")
        or path == "/static/i18n.js"
        or path == "/static/favicon.svg"
        or path == "/static/apple-touch-icon.png"
        or path.startswith("/static/fonts/")
    ):
        return True
    if method == "POST" and path == "/api/mobile/session":
        return True
    return False


def _is_mobile_session_allowed_path(method: str, path: str) -> bool:
    if method == "GET":
        if path in {
            "/api/voice/stream",
            "/api/voice/broadcasts",
            "/api/voice/latest.json",
            "/api/voice/latest.mp3",
            "/api/voice/settings",
            "/api/lenses",
        }:
            return True
        if _MOBILE_AUDIO_PATH_RE.fullmatch(path):
            return True
    if method == "POST" and path in {"/api/voice/speak", "/api/mobile/session/logout", "/api/mobile/feedback"}:
        return True
    return False


def _is_shortcut_allowed_path(method: str, path: str) -> bool:
    return method == "GET" and path in {"/api/voice/latest.json", "/api/voice/latest.mp3"}


_LAN_RFC1918_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def _is_private_lan_client(host: str) -> bool:
    if not host:
        return False
    if host in {"127.0.0.1", "::1", "testclient"}:
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.version != 4:
        return False
    if ip.is_loopback:
        return True
    return any(ip in net for net in _LAN_RFC1918_NETS)


def create_lan_mobile_app(inner_app: FastAPI):
    """Outermost ASGI hard-isolation gate for dedicated LAN mobile voice companion sockets.

    - Allows ONLY explicit RFC1918 IPv4 private LAN clients (and local loopback tests).
    - Explicitly rejects WebSocket and unknown scopes.
    - Hard-blocks every desktop/operator/admin path before FastAPI routing runs.
    - Forces `argus_lan_mobile_only=True` so inner middleware NEVER treats requests as local desktop.
    """

    async def _lan_mobile_asgi(scope: dict[str, Any], receive, send) -> None:
        stype = scope.get("type")
        if stype == "lifespan":
            await inner_app(scope, receive, send)
            return
        if stype == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        if stype != "http":
            return
        client = scope.get("client") or ("", 0)
        client_host = str(client[0] or "")
        method = str(scope.get("method") or "GET").upper()
        path = str(scope.get("path") or "/")

        allowed_path = (
            _is_mobile_public_path(method, path)
            or _is_mobile_session_allowed_path(method, path)
            or _is_shortcut_allowed_path(method, path)
        )
        if not _is_private_lan_client(client_host) or not allowed_path:
            resp = JSONResponse(
                {"detail": "Forbidden: LAN mobile listener exposes only mobile voice companion routes"},
                status_code=403,
            )
            await resp(scope, receive, send)
            return

        new_scope = dict(scope)
        new_scope["argus_lan_mobile_only"] = True
        await inner_app(new_scope, receive, send)

    return _lan_mobile_asgi


def _build_criteria_from_query(
    store: Any,
    *,
    lens_id: str | None = None,
    include_kw: str | None = None,
    exclude_kw: str | None = None,
    min_score: float | None = None,
    tiers: str | None = None,
    topics: str | None = None,
    sources: str | None = None,
    hours_ago: int | None = None,
    scope: str | None = None,
    analysis_mode: str | None = None,
    unread_only: bool = False,
) -> LensCriteria | None:
    base: dict[str, Any] = {}
    has_any = False
    if lens_id:
        ln = store.get_lens(lens_id)
        if ln and isinstance(ln.get("criteria"), dict):
            base.update(ln["criteria"])
            has_any = True
    if include_kw:
        base["include_keywords"] = [x.strip() for x in re.split(r"[,，;；]+", include_kw) if x.strip()]
        has_any = True
    if exclude_kw:
        base["exclude_keywords"] = [x.strip() for x in re.split(r"[,，;；]+", exclude_kw) if x.strip()]
        has_any = True
    if min_score is not None and min_score > 0:
        base["min_score"] = min_score
        has_any = True
    if tiers:
        base["tiers"] = [x.strip().upper() for x in re.split(r"[,，\s]+", tiers) if x.strip()]
        has_any = True
    if topics:
        base["topics"] = [x.strip() for x in re.split(r"[,，]+", topics) if x.strip()]
        has_any = True
    if sources:
        base["sources"] = [x.strip() for x in re.split(r"[,，]+", sources) if x.strip()]
        has_any = True
    if hours_ago is not None and hours_ago > 0:
        base["hours_ago"] = hours_ago
        has_any = True
    if not has_any:
        return None
    if scope:
        base.setdefault("scope", scope)
    if analysis_mode:
        base.setdefault("analysis_mode", analysis_mode)
    if unread_only:
        base["unread_only"] = True
    return LensCriteria.model_validate(base)


def create_app(
    config_path: str | None = None,
    *,
    background_interval_seconds: int = 0,
    pipeline_override: Pipeline | None = None,
    mobile_lan_port: int = 0,
    mobile_lan_hosts: list[str] | None = None,
) -> FastAPI:
    harden_process()
    pipeline = pipeline_override or Pipeline(Settings.load(config_path))

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        bg_task: asyncio.Task | None = None
        maint_task: asyncio.Task | None = None
        if background_interval_seconds >= 60:
            async def _collect_loop() -> None:
                while True:
                    try:
                        rep = await pipeline.collect_async(flush_outbox=True, emit_p1_digest=True)
                        pipeline.store.record_scheduler_job(
                            "collect",
                            status="ok" if not rep.errors else "degraded",
                            summary=f"抓取 {rep.fetched} · 新增 {rep.new_items} · LLM {rep.analyzed_llm} · 投递 {rep.delivered}",
                            error="; ".join(rep.errors[:3]),
                        )
                    except Exception as exc:
                        pipeline.store.record_scheduler_job(
                            "collect",
                            status="error",
                            error=redact_secrets(f"{type(exc).__name__}: {exc}"),
                        )
                        logger.warning("Scheduled ARGUS cycle error: %s", type(exc).__name__)
                    await asyncio.sleep(background_interval_seconds)

            async def _maintenance_loop() -> None:
                while True:
                    try:
                        await pipeline.run_scheduled_maintenance_tick_async()
                    except Exception as exc:
                        logger.warning("Scheduled ARGUS maintenance tick error: %s", type(exc).__name__)
                    await asyncio.sleep(60)

            bg_task = asyncio.create_task(_collect_loop())
            maint_task = asyncio.create_task(_maintenance_loop())
        try:
            yield
        finally:
            if bg_task:
                bg_task.cancel()
            if maint_task:
                maint_task.cancel()

    app = FastAPI(title="ARGUS Personal Global Intelligence", version="2.0.0", lifespan=lifespan)

    @app.exception_handler(RequestValidationError)
    async def _validation_error(_request: Request, exc: RequestValidationError) -> JSONResponse:
        # The default response repeats the rejected input, which may be a token.
        errors = [{k: v for k, v in e.items() if k not in {"input", "ctx"}} for e in exc.errors()]
        return JSONResponse({"detail": jsonable_encoder(errors)}, status_code=422)

    # Cache host Tailscale owner login with lazy refresh; fail-closed if allowlist cannot be verified
    _ts_owner_state: dict[str, Any] = {
        "owner": str(detect_host_endpoints().get("tailscale_owner_login") or "").strip().lower(),
        "checked_at": time.monotonic(),
    }
    _pair_fail_buckets: dict[str, deque[float]] = {}
    _speak_rate_buckets: dict[str, deque[float]] = {}
    _latest_rate_buckets: dict[str, deque[float]] = {}
    _doc_parse_rate_buckets: dict[str, deque[float]] = {}
    _latest_voice_lock = asyncio.Lock()
    _today_brief_lock = asyncio.Lock()
    _rate_lock = threading.Lock()
    _RATE_MAX_KEYS = 512

    def _resolve_allowed_ts_login() -> str:
        explicit = (pipeline.settings.delivery.tailscale_allowed_login or "").strip().lower()
        if explicit:
            return explicit
        now_m = time.monotonic()
        if not _ts_owner_state["owner"] and (now_m - _ts_owner_state["checked_at"]) > 30.0:
            _ts_owner_state["owner"] = str(detect_host_endpoints().get("tailscale_owner_login") or "").strip().lower()
            _ts_owner_state["checked_at"] = now_m
        return str(_ts_owner_state["owner"])

    def _check_rate_limit(
        buckets: dict[str, deque[float]],
        key: str,
        limit: int,
        window_sec: float,
        *,
        record: bool = True,
    ) -> bool:
        with _rate_lock:
            now_m = time.monotonic()
            dq = buckets.get(key)
            if dq is not None:
                while dq and now_m - dq[0] > window_sec:
                    dq.popleft()
                if not dq:
                    buckets.pop(key, None)
                    dq = None
            if dq is not None and len(dq) >= limit:
                return False
            if record:
                if dq is None:
                    # Only evict when adding a NEW key and capacity is full (never evict the active key)
                    if len(buckets) >= _RATE_MAX_KEYS:
                        for bk in list(buckets.keys()):
                            bdq = buckets[bk]
                            while bdq and now_m - bdq[0] > window_sec:
                                bdq.popleft()
                            if not bdq:
                                buckets.pop(bk, None)
                        while len(buckets) >= _RATE_MAX_KEYS:
                            oldest_k = next(iter(buckets))
                            buckets.pop(oldest_k, None)
                    dq = deque()
                    buckets[key] = dq
                dq.append(now_m)
            return True

    def _apply_private_security_headers(response: Response, path: str) -> Response:
        response.headers["Content-Security-Policy"] = CSP_POLICY
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Robots-Tag"] = "noindex, nofollow, noarchive"
        if path.startswith("/api/") or path == "/mobile":
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.middleware("http")
    async def security_and_csrf_middleware(request: Request, call_next) -> Response:
        resp = await _security_and_csrf_dispatch(request, call_next)
        return _apply_private_security_headers(resp, request.url.path)

    async def _security_and_csrf_dispatch(request: Request, call_next) -> Response:
        is_lan_mobile_listener = bool(request.scope.get("argus_lan_mobile_only", False))
        client_host = (request.client.host if request.client else "") or ""
        is_loopback_socket = (not is_lan_mobile_listener) and client_host in {"127.0.0.1", "::1", "testclient"}
        req_host = (request.url.hostname or "").rstrip(".").lower()
        is_loopback_host = req_host in {"127.0.0.1", "localhost", "::1", "testserver"}
        has_proxy_hdrs = any(
            request.headers.get(h)
            for h in ("tailscale-user-login", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto")
        )
        is_local_desktop = (not is_lan_mobile_listener) and is_loopback_socket and is_loopback_host and not has_proxy_hdrs

        # ONLY trust forwarded headers arriving from local loopback reverse proxy (e.g. Tailscale Serve)
        ts_user = request.headers.get("tailscale-user-login", "").strip() if is_loopback_socket else ""
        fwd_proto = request.headers.get("x-forwarded-proto", "").strip().lower() if is_loopback_socket else ""
        effective_scheme = "https" if (request.url.scheme == "https" or (is_loopback_socket and fwd_proto == "https")) else "http"
        request.state.effective_scheme = effective_scheme
        request.state.is_local_desktop = is_local_desktop
        request.state.tailscale_user = ts_user
        request.state.mobile_session = None

        # Fail-closed Tailscale identity allowlist whenever request targets Tailscale Serve (.ts.net or Tailscale headers)
        is_tailscale_req = req_host.endswith(".ts.net") or any(
            k.lower().startswith("tailscale-") for k in request.headers.keys()
        )
        if is_tailscale_req:
            allowed_ts = _resolve_allowed_ts_login()
            if not ts_user or not allowed_ts or ts_user.lower() != allowed_ts:
                return JSONResponse({"detail": "Tailscale identity required and must match allowlist"}, status_code=403)

        expected_token = os.getenv("ARGUS_API_TOKEN", "").strip()
        auth_hdr = request.headers.get("authorization", "")
        bearer_val = auth_hdr[7:].strip() if auth_hdr.lower().startswith("bearer ") else ""
        op_cookie = request.cookies.get(_OPERATOR_COOKIE_NAME, "").strip()
        has_operator_cookie = bool(
            expected_token
            and op_cookie
            and hmac.compare_digest(op_cookie, _operator_cookie_signature(expected_token))
        )
        has_operator_token = bool(
            (expected_token and bearer_val and hmac.compare_digest(bearer_val, expected_token))
            or has_operator_cookie
        )
        request.state.has_operator_token = has_operator_token

        # Validate scoped mobile session cookie / shortcut read-only token
        mobile_cookie = request.cookies.get(_MOBILE_COOKIE_NAME, "").strip()
        mobile_sess = pipeline.store.validate_mobile_session(mobile_cookie) if mobile_cookie else None
        request.state.mobile_session = mobile_sess

        shortcut_hdr = request.headers.get("x-argus-shortcut-token", "").strip() or (bearer_val if not has_operator_token else "")
        has_shortcut_token = False
        if shortcut_hdr and _is_shortcut_allowed_path(request.method, request.url.path):
            stored_sc = ensure_mobile_voice_token(pipeline.shortcut_token_path)
            has_shortcut_token = bool(stored_sc and hmac.compare_digest(shortcut_hdr, stored_sc))

        allow_op_login_gate = bool(expected_token) and (not is_tailscale_req) and (not is_lan_mobile_listener)

        if is_local_desktop:
            # Local operator desktop: keep optional ARGUS_API_TOKEN gate intact for /api/*
            if expected_token and request.url.path.startswith("/api/") and not has_operator_token:
                if not (
                    _is_mobile_public_path(request.method, request.url.path)
                    or _is_operator_login_public_path(request.method, request.url.path)
                    or (mobile_sess and _is_mobile_session_allowed_path(request.method, request.url.path))
                    or has_shortcut_token
                ):
                    return JSONResponse({"detail": "Unauthorized"}, status_code=401)
        else:
            # REMOTE / PROXIED ACCESS (Tailscale Serve / LAN / Docker bridge): Strict Default-Deny Scope Isolation!
            if not has_operator_token:
                if _is_mobile_public_path(request.method, request.url.path):
                    pass
                elif allow_op_login_gate and _is_operator_login_public_path(request.method, request.url.path):
                    pass
                elif has_shortcut_token and _is_shortcut_allowed_path(request.method, request.url.path):
                    pass
                elif mobile_sess and _is_mobile_session_allowed_path(request.method, request.url.path):
                    pass
                elif _is_mobile_session_allowed_path(request.method, request.url.path):
                    return JSONResponse({"detail": "Mobile session required — scan pairing QR code"}, status_code=401)
                elif allow_op_login_gate and request.url.path.startswith("/api/"):
                    return JSONResponse({"detail": "Unauthorized"}, status_code=401)
                else:
                    return JSONResponse(
                        {"detail": "Forbidden: remote/mobile scope cannot access operator/admin endpoints"},
                        status_code=403,
                    )

        # Strict CSRF protection on mutating API calls:
        # 1) Reject cross-site browser Sec-Fetch-Site immediately.
        # 2) Validate Origin / Referer strictly against canonical host & trusted effective_scheme.
        # 3) If BOTH Origin and Referer are missing, require X-ARGUS-CSRF: 1 or Bearer operator token.
        if request.method in {"POST", "PUT", "PATCH", "DELETE"} and request.url.path.startswith("/api/"):
            sec_fetch_site = request.headers.get("sec-fetch-site", "").strip().lower()
            if sec_fetch_site and sec_fetch_site not in {"same-origin", "none"}:
                return JSONResponse({"detail": "Cross-site mutation blocked"}, status_code=403)
            origin = request.headers.get("origin", "").strip()
            referer = request.headers.get("referer", "").strip()
            csrf_hdr = request.headers.get("x-argus-csrf", "").strip()
            if origin and not _is_allowed_origin(origin, request, effective_scheme=effective_scheme):
                return JSONResponse({"detail": "Cross-origin mutation blocked"}, status_code=403)
            if referer and not _is_allowed_origin(referer, request, effective_scheme=effective_scheme):
                return JSONResponse({"detail": "Cross-origin referer blocked"}, status_code=403)
            if not origin and not referer and csrf_hdr != "1" and not has_operator_token:
                return JSONResponse(
                    {"detail": "Missing same-origin proof (Origin/Referer or X-ARGUS-CSRF: 1 required)"},
                    status_code=403,
                )

        return await call_next(request)

    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    _op_login_fail_buckets: dict[str, deque[float]] = {}

    @app.get("/")
    def index(request: Request) -> Response:
        expected_token = os.getenv("ARGUS_API_TOKEN", "").strip()
        if expected_token and not getattr(request.state, "has_operator_token", False):
            login_file = STATIC_DIR / "login.html"
            if not login_file.is_file():
                raise HTTPException(status_code=500, detail="Login assets missing")
            resp = FileResponse(login_file, media_type="text/html; charset=utf-8")
            resp.headers["Cache-Control"] = "no-store"
            return resp
        index_file = STATIC_DIR / "index.html"
        if not index_file.is_file():
            raise HTTPException(status_code=500, detail="Frontend assets missing")
        return FileResponse(index_file, media_type="text/html; charset=utf-8")

    @app.post("/api/auth/login")
    def operator_login(payload: OperatorLoginRequest, request: Request) -> JSONResponse:
        expected_token = os.getenv("ARGUS_API_TOKEN", "").strip()
        if not expected_token:
            return JSONResponse({"authenticated": True, "token_required": False})
        ip_key = (request.client.host if request.client else "unknown") or "unknown"
        if not _check_rate_limit(_op_login_fail_buckets, ip_key, limit=8, window_sec=300.0, record=False):
            raise HTTPException(status_code=429, detail="Too many failed sign-in attempts; retry later")
        if not hmac.compare_digest(payload.token.strip(), expected_token):
            _check_rate_limit(_op_login_fail_buckets, ip_key, limit=8, window_sec=300.0, record=True)
            raise HTTPException(status_code=401, detail="Invalid operator token")
        effective_scheme = getattr(request.state, "effective_scheme", "http")
        resp = JSONResponse({"authenticated": True, "token_required": True})
        resp.set_cookie(
            key=_OPERATOR_COOKIE_NAME,
            value=_operator_cookie_signature(expected_token),
            max_age=7 * 86400,
            path="/",
            httponly=True,
            samesite="strict",
            secure=(effective_scheme == "https"),
        )
        return resp

    @app.post("/api/auth/logout")
    def operator_logout() -> JSONResponse:
        resp = JSONResponse({"authenticated": False})
        resp.delete_cookie(_OPERATOR_COOKIE_NAME, path="/")
        return resp

    @app.get("/robots.txt", response_class=PlainTextResponse)
    def private_robots_txt() -> PlainTextResponse:
        return PlainTextResponse("User-agent: *\nDisallow: /\n", media_type="text/plain; charset=utf-8")

    @app.get("/favicon.ico")
    def favicon() -> Response:
        svg_path = STATIC_DIR / "favicon.svg"
        if svg_path.is_file():
            return FileResponse(svg_path, media_type="image/svg+xml")
        return Response(status_code=204)

    @app.get("/manifest.json")
    def manifest() -> JSONResponse:
        return JSONResponse(PWA_MANIFEST)

    @app.get("/manifest-mobile.json")
    def manifest_mobile() -> JSONResponse:
        return JSONResponse(MOBILE_PWA_MANIFEST)

    @app.get("/mobile")
    def mobile_companion() -> Response:
        mobile_file = STATIC_DIR / "mobile.html"
        if not mobile_file.is_file():
            raise HTTPException(status_code=500, detail="Mobile companion assets missing")
        return FileResponse(mobile_file, media_type="text/html; charset=utf-8")

    @app.get("/sw.js", response_class=PlainTextResponse)
    def service_worker() -> PlainTextResponse:
        return PlainTextResponse(SERVICE_WORKER_JS, media_type="application/javascript")

    def _req_lang(explicit: str | None = None, request: Request | None = None) -> str:
        accept_lang = request.headers.get("accept-language") if request is not None else None
        return detect_request_language(
            explicit=explicit,
            accept_language=accept_lang,
            default=pipeline.settings.delivery.language,
        )

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        return {
            "status": "ok",
            "llm_enabled": pipeline.llm.enabled,
            "model": pipeline.llm.model,
            "language": normalize_language(pipeline.settings.delivery.language),
        }

    @app.get("/api/public/config")
    def public_config_admin() -> dict[str, Any]:
        return {"public_showcase": False, "readonly": False}

    @app.get("/api/status")
    def status() -> dict[str, Any]:
        return pipeline.store.stats()

    @app.get("/api/analytics/overview")
    def analytics_overview(
        request: Request,
        scope: str = Query("signal"),
        since_iso: str | None = None,
        until_iso: str | None = None,
        topic: str | None = None,
        source: str | None = None,
        analysis_mode: str | None = None,
        tier: str | None = None,
        unread_only: bool = Query(False),
        hours_ago: int | None = Query(None, ge=1, le=720),
        focus_item_id: str = "",
        lens_id: str | None = None,
        include_kw: str | None = None,
        exclude_kw: str | None = None,
        min_score: float | None = Query(None, ge=0.0, le=10.0),
        tiers: str | None = None,
        topics: str | None = None,
        sources: str | None = None,
        lang: str | None = Query(None),
    ) -> dict[str, Any]:
        prof = pipeline.reload_profile()
        lens_crit = _build_criteria_from_query(
            pipeline.store,
            lens_id=lens_id,
            include_kw=include_kw,
            exclude_kw=exclude_kw,
            min_score=min_score,
            tiers=tiers,
            topics=topics,
            sources=sources,
            hours_ago=hours_ago,
            scope=scope,
            analysis_mode=analysis_mode,
            unread_only=unread_only,
        )
        eff_scope = lens_crit.scope if (lens_id and lens_crit is not None) else scope
        return build_analytics_overview(
            pipeline.store,
            prof,
            pipeline.settings.delivery,
            scope=eff_scope,
            since_iso=since_iso,
            until_iso=until_iso,
            topic=topic,
            source=source,
            analysis_mode=analysis_mode,
            tier=tier,
            unread_only=unread_only,
            hours_ago=hours_ago,
            focus_item_id=focus_item_id,
            lens_criteria=lens_crit,
            lang=_req_lang(lang, request),
            llm_enabled=bool(pipeline.llm.enabled),
            use_cached_synthesis=True,
        )

    @app.post("/api/synthesis/refresh")
    async def refresh_overall_synthesis(req: SynthesisRefreshRequest, request: Request) -> dict[str, Any]:
        from datetime import datetime, timedelta, timezone

        eff_lang = _req_lang(req.lang, request)
        prof = pipeline.reload_profile()
        effective_since = (
            (datetime.now(timezone.utc) - timedelta(hours=int(req.hours_ago))).replace(microsecond=0).isoformat()
            if req.hours_ago
            else None
        )
        all_items = pipeline.store.all_items()
        delivery_map = pipeline.store.item_delivery_map()
        read_ids = pipeline.store.read_item_ids()
        muted_sources_l = {s.strip().lower() for s in (prof.muted_sources or []) if s.strip()}
        muted_kw_l = [k.strip().lower() for k in (prof.muted_keywords or []) if k.strip()]
        scoped_pairs: list[tuple[Any, dict[str, Any]]] = []
        for it in all_items:
            d = classify_item_dimensions(it, delivery_map.get(it.item_id, []))
            if not _matches_filters(
                it,
                d,
                scope=req.scope,
                since_iso=effective_since,
                unread_only=req.unread_only,
                read_ids=read_ids,
            ):
                continue
            if req.scope != "all":
                if (it.source or "").strip().lower() in muted_sources_l:
                    continue
                if muted_kw_l:
                    an = it.analysis if isinstance(it.analysis, dict) else {}
                    blob_l = f"{it.title} {an.get('chinese_title', '')} {an.get('summary_zh', '')}".lower()
                    if any(mk in blob_l for mk in muted_kw_l):
                        continue
            scoped_pairs.append((it, d))
        tier_rank = {"P0": 0, "P1": 1, "P2": 2}
        scoped_pairs.sort(
            key=lambda x: (
                tier_rank.get(x[1]["priority_tier"], 3),
                0 if x[1]["analysis_mode"] == "llm" else 1,
                -float(x[0].score or 0.0),
                x[0].collected_at,
            )
        )
        scoped = [it for it, _ in scoped_pairs[:40]]
        win_lbl = (
            (f"Last {req.hours_ago}h" if eff_lang == "en" else f"近 {req.hours_ago} 小时")
            if req.hours_ago
            else ("current window" if eff_lang == "en" else "当前视图窗口")
        )
        syn = await asyncio.to_thread(
            synthesize_overall_judgment_and_trends,
            scoped,
            prof,
            llm=pipeline.llm,
            use_llm=bool(req.use_llm and pipeline.llm.enabled),
            lang=eff_lang,
            window_label=win_lbl,
            max_trends=4,
            include_work_context=True,
        )
        if syn.get("synthesis_mode") == "llm" and scoped:
            cache_key = compute_synthesis_cache_key(
                prof,
                scoped,
                lang=eff_lang,
                scope=req.scope,
                hours_ago=req.hours_ago,
            )
            pipeline.store.save_cached_synthesis(cache_key, syn)
        return {"overall_synthesis": syn}

    @app.get("/api/analytics/holo")
    def analytics_holo(
        scope: str = Query("signal"),
        lens_id: str | None = None,
        include_kw: str | None = None,
        exclude_kw: str | None = None,
        min_score: float | None = Query(None, ge=0.0, le=10.0),
        tiers: str | None = None,
        topics: str | None = None,
        sources: str | None = None,
        hours_ago: int | None = Query(None, ge=1, le=720),
        analysis_mode: str | None = None,
        unread_only: bool = Query(False),
    ) -> dict[str, Any]:
        prof = pipeline.reload_profile()
        lens_crit = _build_criteria_from_query(
            pipeline.store,
            lens_id=lens_id,
            include_kw=include_kw,
            exclude_kw=exclude_kw,
            min_score=min_score,
            tiers=tiers,
            topics=topics,
            sources=sources,
            hours_ago=hours_ago,
            scope=scope,
            analysis_mode=analysis_mode,
            unread_only=unread_only,
        )
        return build_holo_scene_data(pipeline.store, prof, criteria=lens_crit, scope=scope)

    @app.get("/api/lenses")
    def list_lenses() -> list[dict[str, Any]]:
        lenses = pipeline.store.list_lenses()
        all_items = pipeline.store.all_items()
        delivery_map = pipeline.store.item_delivery_map()
        read_ids = pipeline.store.read_item_ids()
        pairs = [(it, classify_item_dimensions(it, delivery_map.get(it.item_id, []))) for it in all_items]
        for ln in lenses:
            crit = ln.get("criteria") or {}
            ln["match_count"] = sum(
                1 for it, d in pairs if matches_lens_criteria(it, d, crit, read_ids=read_ids)
            )
        return lenses

    @app.post("/api/lenses/parse")
    def parse_lens_intent(req: LensParseRequest, request: Request) -> dict[str, Any]:
        prof = pipeline.reload_profile()
        known_sources = sorted({s.name for s in pipeline.active_sources()} | {it.source for it in pipeline.store.all_items()})
        parsed = parse_natural_language_lens(req.query, prof, known_sources, lang=_req_lang(req.lang, request))
        crit = LensCriteria.model_validate(parsed["criteria"])
        delivery_map = pipeline.store.item_delivery_map()
        read_ids = pipeline.store.read_item_ids()
        matched: list[dict[str, Any]] = []
        for it in pipeline.store.all_items():
            dims = classify_item_dimensions(it, delivery_map.get(it.item_id, []))
            if matches_lens_criteria(it, dims, crit, read_ids=read_ids):
                matched.append(serialize_item_summary(it, dims, include_body=False, is_read=it.item_id in read_ids))
        matched.sort(key=lambda x: (-float(x["score"] or 0.0), x["collected_at"]))
        return {
            "query": req.query,
            "criteria": crit.model_dump(),
            "explanation": parsed["explanation"],
            "mode": parsed["mode"],
            "compare_entities": parsed.get("compare_entities") or [],
            "preview_count": len(matched),
            "preview_items": matched[:8],
        }

    @app.post("/api/lenses")
    def upsert_lens(req: LensUpsertRequest) -> dict[str, Any]:
        return pipeline.store.upsert_lens(
            lens_id=req.lens_id,
            name=req.name,
            description=req.description,
            criteria=req.criteria.model_dump(),
            voice_auto_broadcast=req.voice_auto_broadcast,
            pinned=req.pinned,
        )

    @app.post("/api/lenses/{lens_id}/voice")
    def toggle_lens_voice(lens_id: str, req: LensVoiceToggleRequest) -> dict[str, Any]:
        updated = pipeline.store.set_lens_voice_auto(lens_id, req.enabled)
        if not updated:
            raise HTTPException(status_code=404, detail="Lens not found")
        return updated

    @app.delete("/api/lenses/{lens_id}")
    def delete_lens(lens_id: str) -> dict[str, Any]:
        if not pipeline.store.delete_lens(lens_id):
            raise HTTPException(status_code=404, detail="Lens not found")
        return {"status": "deleted", "lens_id": lens_id}

    @app.get("/api/items")
    def list_items(
        limit: int = Query(100, ge=1, le=500),
        offset: int = Query(0, ge=0, le=5000),
        minimum_score: float = 0.0,
        tier: str | None = None,
        scope: str = Query("all"),
        analysis_mode: str | None = None,
        topic: str | None = None,
        source: str | None = None,
        source_type: str | None = None,
        evidence_status: str | None = None,
        delivery_status: str | None = None,
        since_iso: str | None = None,
        until_iso: str | None = None,
        unread_only: bool = Query(False),
        compact: bool = Query(False),
        lens_id: str | None = None,
        include_kw: str | None = None,
        exclude_kw: str | None = None,
        min_score: float | None = Query(None, ge=0.0, le=10.0),
        tiers: str | None = None,
        topics: str | None = None,
        sources: str | None = None,
        hours_ago: int | None = Query(None, ge=1, le=720),
    ) -> JSONResponse:
        all_items = pipeline.store.all_items()
        delivery_map = pipeline.store.item_delivery_map()
        read_ids = pipeline.store.read_item_ids()
        active_profile = pipeline.reload_profile()
        lens_crit = _build_criteria_from_query(
            pipeline.store,
            lens_id=lens_id,
            include_kw=include_kw,
            exclude_kw=exclude_kw,
            min_score=min_score,
            tiers=tiers,
            topics=topics,
            sources=sources,
            hours_ago=hours_ago,
            scope=scope,
            analysis_mode=analysis_mode,
            unread_only=unread_only,
        )
        eff_scope = lens_crit.scope if (lens_id and lens_crit is not None) else scope
        enforce_mutes = eff_scope != "all"
        total_matched = 0
        matched: list[dict[str, Any]] = []
        from collections import Counter as _Counter, defaultdict as _defaultdict
        from .analytics import _is_item_muted_by_profile as _is_muted_item

        cluster_counts = _Counter(it.cluster_id for it in all_items if it.cluster_id)
        cluster_sources_map: dict[str, list[str]] = _defaultdict(list)
        for it in all_items:
            if it.cluster_id and it.source and it.source not in cluster_sources_map[it.cluster_id]:
                cluster_sources_map[it.cluster_id].append(it.source)
        for it in all_items:
            if it.score < minimum_score:
                continue
            dims = classify_item_dimensions(it, delivery_map.get(it.item_id, []))
            if not _matches_filters(
                it,
                dims,
                scope=eff_scope,
                analysis_mode=analysis_mode,
                tier=tier,
                topic=topic,
                source=source,
                source_type=source_type,
                evidence_status=evidence_status,
                delivery_status=delivery_status,
                since_iso=since_iso,
                until_iso=until_iso,
                unread_only=unread_only,
                read_ids=read_ids,
            ):
                continue
            if lens_crit is not None and not matches_lens_criteria(it, dims, lens_crit, read_ids=read_ids):
                continue
            if enforce_mutes:
                ms, mk = _is_muted_item(it, active_profile)
                if mk or (ms and not source):
                    continue
            total_matched += 1
            if total_matched <= offset or len(matched) >= limit:
                continue
            c_sz = cluster_counts.get(it.cluster_id, 1) if it.cluster_id else 1
            c_srcs = cluster_sources_map.get(it.cluster_id, [it.source]) if it.cluster_id else [it.source]
            if compact:
                matched.append(
                    serialize_item_summary(
                        it,
                        dims,
                        include_body=False,
                        is_read=it.item_id in read_ids,
                        profile=active_profile,
                        cluster_size=c_sz,
                        cluster_sources=c_srcs,
                    )
                )
            else:
                pub = it.to_public_dict()
                summ = serialize_item_summary(
                    it,
                    dims,
                    include_body=False,
                    is_read=it.item_id in read_ids,
                    profile=active_profile,
                    cluster_size=c_sz,
                    cluster_sources=c_srcs,
                )
                pub.update(
                    {
                        "chinese_title": summ["chinese_title"],
                        "english_title": summ["english_title"],
                        "summary_en": summ["summary_en"],
                        "output_language": summ["output_language"],
                        "item_kind": dims["item_kind"],
                        "analysis_mode": dims["analysis_mode"],
                        "evidence_status": dims["evidence_status"],
                        "delivery_status": dims["delivery_status"],
                        "delivery_channels": dims["delivery_channels"],
                        "is_read": it.item_id in read_ids,
                        "match_reasons": summ["match_reasons"],
                        "cluster_size": summ["cluster_size"],
                        "cluster_sources": summ["cluster_sources"],
                    }
                )
                matched.append(pub)
        return JSONResponse(matched, headers={"X-Total-Count": str(total_matched)})

    @app.post("/api/items/mark-read")
    def batch_mark_read(req: BatchReadRequest) -> dict[str, Any]:
        updated = pipeline.store.mark_items_read(req.item_ids, is_read=req.read)
        return {"updated": updated, "read": req.read}

    @app.get("/api/items/{item_id}")
    def get_item_detail(item_id: str) -> dict[str, Any]:
        item = pipeline.store.get_item(item_id)
        if item is None:
            raise HTTPException(status_code=404, detail="Item not found")
        delivery_map = pipeline.store.item_delivery_map()
        read_ids = pipeline.store.read_item_ids()
        deliv_recs = delivery_map.get(item.item_id, [])
        dims = classify_item_dimensions(item, deliv_recs)
        payload = serialize_item_summary(item, dims, include_body=True, is_read=item.item_id in read_ids)
        payload["delivery_records"] = deliv_recs
        payload["feedback"] = pipeline.store.item_feedback(item.item_id)
        payload["score_breakdown"] = explain_score_breakdown(item, pipeline.reload_profile(), pipeline.store)
        if item.source_type == "horizon_github_commit":
            repo_slug = _extract_repo_slug(item)
            recent_pool = pipeline.store.recent_items(limit=400)
            later_rels = find_releases_after_commit(item, recent_pool, max_releases=3)
            has_release_sub = False
            if repo_slug:
                for s in pipeline.active_sources():
                    if not s.enabled:
                        continue
                    sk, _, _, _ = pipeline._resolve_repo_stream(s.kind, s.repo, s.url, s.branch)
                    if sk == ("horizon_github_release", repo_slug, ""):
                        has_release_sub = True
                        break
            confirmed_stable = any(r.get("matched_in_notes") and not r.get("is_prerelease") for r in later_rels)
            confirmed_pre = any(r.get("matched_in_notes") and r.get("is_prerelease") for r in later_rels)
            has_newer = bool(later_rels)
            if confirmed_stable:
                rel_state = "confirmed_stable"
            elif confirmed_pre:
                rel_state = "confirmed_prerelease"
            elif has_newer:
                rel_state = "newer_release_unconfirmed"
            else:
                rel_state = "unreleased"
            payload["github_release_status"] = {
                "repo": repo_slug,
                "branch": str((item.metadata or {}).get("branch") or ""),
                "is_default_branch": _is_commit_default_branch(item),
                "short_sha": str((item.metadata or {}).get("short_sha") or ""),
                "release_state": rel_state,
                "has_newer_release": has_newer,
                "fix_confirmed_in_release": confirmed_stable,
                "fix_confirmed_in_prerelease": confirmed_pre,
                "releases_subscribed": has_release_sub,
                "later_releases": later_rels,
            }
        elif item.source_type == "horizon_github_release" and not payload.get("tracked_commits"):
            recent_pool = pipeline.store.recent_items(limit=400)
            payload["tracked_commits"] = find_tracked_commits_for_release(item, recent_pool, max_commits=8)
        siblings = pipeline.store.list_cluster_siblings(item.cluster_id, exclude_item_id=item.item_id, limit=6)
        payload["cluster_siblings"] = [
            serialize_item_summary(
                sib,
                classify_item_dimensions(sib, delivery_map.get(sib.item_id, [])),
                is_read=sib.item_id in read_ids,
            )
            for sib in siblings
        ]
        payload["related_research"] = pipeline.store.list_research_for_item(item.item_id, limit=5)
        return payload

    @app.post("/api/items/{item_id}/read")
    def set_item_read(item_id: str, req: ReadStateRequest) -> dict[str, Any]:
        if pipeline.store.get_item(item_id) is None:
            raise HTTPException(status_code=404, detail="Item not found")
        pipeline.store.mark_items_read([item_id], is_read=req.read)
        return {"item_id": item_id, "is_read": req.read}

    @app.post("/api/items/{item_id}/analyze")
    async def analyze_single_item(item_id: str, request: Request, lang: str | None = Query(None)) -> dict[str, Any]:
        try:
            await pipeline.analyze_single_item_async(item_id, lang=_req_lang(lang, request))
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="Item not found") from exc
        except Exception as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        return get_item_detail(item_id)

    @app.get("/api/search")
    def search_items(
        q: str = Query(..., min_length=1),
        limit: int = Query(30, ge=1, le=100),
        scope: str = Query("all"),
    ) -> list[dict[str, Any]]:
        hits = pipeline.store.search_items(q, limit=min(100, limit * 2))
        delivery_map = pipeline.store.item_delivery_map()
        out: list[dict[str, Any]] = []
        for it in hits:
            dims = classify_item_dimensions(it, delivery_map.get(it.item_id, []))
            if not _matches_filters(it, dims, scope=scope):
                continue
            out.append(serialize_item_summary(it, dims, include_body=False))
            if len(out) >= limit:
                break
        return out

    @app.post("/api/items/{item_id}/feedback")
    def feedback(item_id: str, req: FeedbackRequest) -> dict[str, Any]:
        try:
            return pipeline.record_feedback_and_adapt(item_id, req.label, note=req.note)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="Item not found") from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/profile")
    def get_profile() -> dict[str, Any]:
        prof = pipeline.reload_profile()
        out = prof.model_dump(mode="json")
        out["work_context"]["is_filled"] = prof.work_context.is_filled
        return out

    @app.put("/api/profile/context")
    def update_profile_work_context(req: WorkContextRequest) -> dict[str, Any]:
        prof = pipeline.reload_profile()
        wc = UserWorkContext(
            role_title=req.role_title.strip(),
            current_projects=req.current_projects.strip(),
            specific_focus=req.specific_focus.strip(),
            current_goals=req.current_goals.strip(),
            focus_entities=req.focus_entities,  # type: ignore[arg-type]
            constraints_or_risks=req.constraints_or_risks.strip(),
            source_doc_name=req.source_doc_name.strip()[:120],
            updated_at=utc_now(),
        )
        updated = prof.model_copy(update={"work_context": wc})
        pipeline.save_profile(updated)
        pipeline.store.clear_synthesis_cache()
        out = updated.model_dump(mode="json")
        out["work_context"]["is_filled"] = wc.is_filled
        return out

    @app.post("/api/profile/parse-document")
    async def parse_profile_document(
        request: Request,
        file: UploadFile = File(...),
        lang: str | None = Form(default=None),
        use_llm: bool = Form(default=True),
    ) -> dict[str, Any]:
        client_key = (request.client.host if request.client else "local") or "local"
        if not _check_rate_limit(_doc_parse_rate_buckets, client_key, limit=12, window_sec=60.0):
            raise HTTPException(status_code=429, detail="文档解析请求过于频繁，请稍后再试。")

        chunks: list[bytes] = []
        total = 0
        try:
            while True:
                chunk = await file.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_PERSONAL_DOC_BYTES:
                    raise HTTPException(
                        status_code=413,
                        detail=f"文件体积超过上限（最大支持 {MAX_PERSONAL_DOC_BYTES // (1024 * 1024)} MB）。",
                    )
                chunks.append(chunk)
        finally:
            await file.close()

        raw_bytes = b"".join(chunks)
        eff_lang = _req_lang(lang, request)
        try:
            parsed = await asyncio.to_thread(
                extract_work_context_from_document,
                raw_bytes,
                file.filename or "personal-focus.txt",
                llm=pipeline.llm,
                use_llm=bool(use_llm and pipeline.llm.enabled),
                lang=eff_lang,
            )
        except DocumentExtractionError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return parsed

    @app.post("/api/profile/topics")
    def upsert_topic(req: TopicUpsertRequest) -> dict[str, Any]:
        prof = pipeline.reload_profile()
        topics = [t for t in prof.topics if t.id != req.id]
        topics.append(ProfileTopic(**req.model_dump()))
        updated = prof.model_copy(update={"topics": topics})
        pipeline.save_profile(updated)
        return updated.model_dump(mode="json")

    @app.delete("/api/profile/topics/{topic_id}")
    def delete_topic(topic_id: str) -> dict[str, Any]:
        prof = pipeline.reload_profile()
        topics = [t for t in prof.topics if t.id != topic_id]
        updated = prof.model_copy(update={"topics": topics})
        pipeline.save_profile(updated)
        return updated.model_dump(mode="json")

    @app.post("/api/profile/muted")
    def set_muted(req: MutedKeywordsRequest) -> dict[str, Any]:
        prof = pipeline.reload_profile()

        def _dedupe_norm(vals: list[str], max_item_len: int) -> list[str]:
            seen: set[str] = set()
            out: list[str] = []
            for raw in vals:
                s = raw.strip()[:max_item_len]
                if s and s.lower() not in seen:
                    seen.add(s.lower())
                    out.append(s)
            return out

        updates: dict[str, Any] = {"muted_keywords": _dedupe_norm(req.muted_keywords, 80)}
        if req.muted_sources is not None:
            updates["muted_sources"] = _dedupe_norm(req.muted_sources, 160)
        updated = prof.model_copy(update=updates)
        pipeline.save_profile(updated)
        return updated.model_dump(mode="json")

    @app.post("/api/profile/mute-source")
    def mute_source_route(req: MuteSourceRequest) -> dict[str, Any]:
        try:
            return pipeline.mute_source(req.source, mute=req.mute)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/profile/mute-keyword")
    def mute_keyword_route(req: MuteKeywordRequest) -> dict[str, Any]:
        try:
            return pipeline.mute_keyword(req.keyword, mute=req.mute)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/collect")
    async def trigger_collect(request: Request, lang: str | None = Query(None)) -> dict[str, Any]:
        rep = await pipeline.collect_async(flush_outbox=True, emit_p1_digest=True, lang=_req_lang(lang, request))
        return {
            "run_id": rep.run_id,
            "fetched": rep.fetched,
            "webpage_events": rep.webpage_events,
            "new_items": rep.new_items,
            "analyzed_llm": rep.analyzed_llm,
            "analyzed_fallback": rep.analyzed_fallback,
            "enqueued": rep.enqueued,
            "delivered": rep.delivered,
            "errors": rep.errors,
        }

    @app.post("/api/hunter/run")
    async def trigger_hunt(req: HuntRequest, request: Request) -> dict[str, Any]:
        rep = await pipeline.hunt_async(custom_query=req.query, lang=_req_lang(req.lang, request))
        return {
            "hunt_id": rep.hunt_id,
            "queries_used": rep.queries_used,
            "budget_max": rep.budget_max,
            "stop_reason": rep.stop_reason,
            "candidates_added": rep.candidates_added,
            "errors": rep.errors,
        }

    @app.post("/api/hunter/trial-promote")
    async def trigger_hunter_trial_promote(req: TrialPromoteRequest) -> dict[str, Any]:
        return await pipeline.trial_and_promote_candidates_async(
            max_promote=req.max_promote,
            min_quality=req.min_quality,
        )

    @app.get("/api/hunter/candidates")
    def hunter_candidates(status: str | None = None) -> list[dict[str, Any]]:
        cands = pipeline.store.list_candidate_sources(status=status)
        dyn_by_cand = {ds["candidate_id"]: ds for ds in pipeline.store.list_dynamic_sources()}
        for c in cands:
            ds = dyn_by_cand.get(c["candidate_id"])
            c["dynamic_source"] = ds
        return cands

    @app.post("/api/hunter/candidates/{candidate_id}")
    def update_candidate(candidate_id: str, req: CandidateStatusRequest) -> dict[str, Any]:
        try:
            ok = pipeline.store.update_candidate_status(candidate_id, req.status)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not ok:
            raise HTTPException(status_code=404, detail="Candidate not found")
        return {"candidate_id": candidate_id, "status": req.status}

    @app.post("/api/hunter/candidates/{candidate_id}/promote")
    async def promote_candidate(candidate_id: str) -> dict[str, Any]:
        try:
            res = await pipeline.promote_candidate_async(candidate_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="Candidate not found") from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if res.get("status") == "failed":
            return JSONResponse(res, status_code=422)
        return res

    @app.get("/api/sources")
    def list_sources() -> dict[str, Any]:
        return {
            "static_sources": [
                {
                    "name": s.name,
                    "kind": s.kind,
                    "url": s.url,
                    "repo": s.repo,
                    "branch": s.branch,
                    "channel": s.channel,
                    "subreddit": s.subreddit,
                    "enabled": s.enabled,
                    "disabled_reason": s.disabled_reason,
                    "tags": s.tags,
                }
                for s in pipeline.settings.sources
            ],
            "dynamic_sources": pipeline.store.list_dynamic_sources(),
            "webpage_watches": [w.model_dump(mode="json") for w in pipeline.active_webpage_watches()],
            "source_health": pipeline.store.list_source_health(),
        }

    @app.post("/api/sources/manual")
    async def add_manual_source(req: ManualSourceRequest) -> dict[str, Any]:
        try:
            res = await pipeline.add_manual_source_async(
                kind=req.kind,
                name=req.name,
                target=req.target,
                tags=req.tags,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        if res.get("status") == "failed":
            return JSONResponse(res, status_code=422)
        return res

    @app.delete("/api/sources/dynamic/{source_id}")
    def delete_dynamic_source(source_id: str) -> dict[str, Any]:
        ok = pipeline.store.delete_dynamic_source(source_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Dynamic source not found")
        return {"status": "deleted", "source_id": source_id}

    @app.post("/api/ask")
    def ask_memory(req: AskRequest, request: Request) -> dict[str, Any]:
        hist = [{"role": h.role, "content": h.content} for h in req.history]
        return pipeline.ask(req.question, history=hist, lang=_req_lang(req.lang, request))

    def _ensure_brief_synthesis(brief: dict[str, Any], prof) -> dict[str, Any]:
        syn = brief.get("overall_synthesis")
        if isinstance(syn, dict) and str(syn.get("overall_judgment") or "").strip():
            return brief
        enriched = dict(brief)
        enriched["overall_synthesis"] = synthesize_brief_fallback_from_sections(
            brief,
            prof,
            lang=str(brief.get("language") or "zh-CN"),
            include_work_context=True,
        )
        return enriched

    @app.get("/api/briefs")
    def list_briefs(
        kind: str | None = None,
        lang: str | None = Query(None),
        limit: int = Query(20, ge=1, le=60),
    ) -> list[dict[str, Any]]:
        eff_filter = normalize_language(lang) if (lang and lang.strip()) else None
        prof = pipeline.reload_profile()
        return [_ensure_brief_synthesis(b, prof) for b in pipeline.store.list_briefings(kind=kind, language=eff_filter, limit=limit)]

    @app.get("/api/briefs/today")
    async def get_or_build_today_brief(request: Request, lang: str | None = Query(None)) -> dict[str, Any]:
        from datetime import datetime
        from zoneinfo import ZoneInfo

        eff_lang = _req_lang(lang, request)
        prof = pipeline.reload_profile()
        today_str = datetime.now(ZoneInfo(pipeline.settings.delivery.timezone)).strftime("%Y-%m-%d")

        def _find_today() -> dict[str, Any] | None:
            for b in pipeline.store.list_briefings(kind="daily", language=eff_lang, limit=6):
                if today_str in str(b.get("window_key") or "") or today_str in str(b.get("title") or ""):
                    return _ensure_brief_synthesis(b, prof)
            return None

        found = _find_today()
        if found is not None:
            return found
        async with _today_brief_lock:
            found = _find_today()
            if found is not None:
                return found
            built = await pipeline.generate_and_save_briefing_async(kind="daily", days=1, enqueue_delivery=False, lang=eff_lang)
            return _ensure_brief_synthesis(built, prof)

    @app.post("/api/briefs/generate")
    async def generate_briefing(req: BriefingGenerateRequest, request: Request) -> dict[str, Any]:
        try:
            return await pipeline.generate_and_save_briefing_async(
                kind=req.kind,
                days=req.days,
                enqueue_delivery=req.enqueue_delivery,
                lang=_req_lang(req.lang, request),
            )
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.get("/api/entities/timeline")
    def entity_timeline(
        entity: str = Query("openai", min_length=1, max_length=120),
        days: int = Query(30, ge=1, le=90),
    ) -> dict[str, Any]:
        return build_entity_timeline(pipeline.store, entity, days=days)

    @app.get("/api/ops/status")
    def ops_status() -> dict[str, Any]:
        return pipeline.ops_status()

    @app.get("/api/ops/agy-status")
    def ops_agy_status() -> dict[str, Any]:
        """Desktop operator-only: inspect local official Antigravity CLI availability & personal quota summary."""
        st = pipeline.llm.agy_runner.check_usage()
        st["active_provider"] = pipeline.llm.provider
        st["active_agy_model"] = pipeline.llm.agy_model
        st["fallback_to_aurelis"] = pipeline.llm.agy_fallback_to_aurelis
        return st

    @app.post("/api/ops/backup-verify")
    def run_backup_verify() -> dict[str, Any]:
        return pipeline.run_backup_and_verify()

    @app.post("/api/ops/legacy/archive")
    def archive_legacy() -> dict[str, Any]:
        archive_dir = pipeline.settings.db_path.parent / "backups"
        return pipeline.store.archive_legacy_items(archive_dir)

    @app.post("/api/ops/backfill")
    async def trigger_llm_backfill(req: BackfillRequest) -> dict[str, Any]:
        return await pipeline.run_llm_backfill_async(
            batch_size=req.batch_size,
            daily_call_cap=req.daily_call_cap,
        )

    @app.post("/api/ops/recluster")
    def trigger_recluster(req: ReclusterRequest) -> dict[str, Any]:
        return pipeline.recluster_corpus(limit=req.limit)

    @app.post("/api/ops/retention")
    def trigger_retention_cleanup() -> dict[str, Any]:
        return pipeline.run_retention_cleanup()

    @app.post("/api/delivery/settings")
    async def update_delivery_settings(req: DeliverySettingsRequest) -> dict[str, Any]:
        updates = req.model_dump(exclude={"apprise_urls_text", "ntfy_auth", "reddit_client_id", "reddit_client_secret"}, exclude_none=True)
        try:
            return await pipeline.update_delivery_settings_async(
                policy_updates=updates,
                apprise_urls_text=req.apprise_urls_text,
                ntfy_auth=req.ntfy_auth,
                reddit_client_id=req.reddit_client_id,
                reddit_client_secret=req.reddit_client_secret,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/api/delivery/test")
    async def test_delivery_channels(request: Request, lang: str | None = Query(None)) -> dict[str, Any]:
        results = await pipeline.send_test_notification_async(lang=_req_lang(lang, request))
        return {"results": results, "any_ok": any(r["ok"] for r in results)}

    @app.post("/api/research")
    async def deep_research(req: ResearchRequest, request: Request) -> dict[str, Any]:
        try:
            return await pipeline.deep_research_async(topic=req.topic, item_id=req.item_id, lang=_req_lang(req.lang, request))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/research")
    def list_research() -> list[dict[str, Any]]:
        return pipeline.store.list_deep_research()

    @app.get("/api/clusters")
    def list_clusters() -> list[dict[str, Any]]:
        return pipeline.store.list_clusters()

    @app.get("/api/reports/weekly")
    def weekly_report(request: Request, days: int = Query(7, ge=1, le=31), lang: str | None = Query(None)) -> dict[str, Any]:
        eff_lang = _req_lang(lang, request)
        md = pipeline.generate_brief_report(days=days, enqueue_delivery=False, lang=eff_lang)
        return {"days": days, "language": eff_lang, "markdown": md}

    @app.get("/api/outbox")
    def list_outbox() -> list[dict[str, Any]]:
        return pipeline.store.list_outbox()

    @app.post("/api/outbox/flush")
    async def flush_outbox() -> dict[str, Any]:
        s = await pipeline.dispatcher.flush_async()
        return {
            "sent": s.sent,
            "deferred_dnd": s.deferred_dnd,
            "deferred_rate_limit": s.deferred_rate_limit,
            "retried": s.retried,
            "dead_lettered": s.dead_lettered,
            "errors": s.errors,
        }

    @app.get("/api/watches")
    def list_watches() -> list[dict[str, Any]]:
        return pipeline.store.list_webpage_snapshots_enriched()

    @app.get("/api/runs")
    def list_runs() -> list[dict[str, Any]]:
        return pipeline.store.recent_runs()

    # ---------- Secure Mobile Pairing & Voice Broadcast Endpoints ----------
    def _resolve_endpoints(lang: str | None = None, request: Request | None = None) -> dict[str, Any]:
        return detect_host_endpoints(
            port=18520,
            mobile_lan_port=mobile_lan_port,
            active_lan_hosts=None if mobile_lan_hosts is None else list(mobile_lan_hosts),
            configured_base_url=pipeline.settings.delivery.mobile_public_base_url,
            lang=_req_lang(lang, request),
        )

    @app.post("/api/mobile/pairing/issue")
    def issue_mobile_pairing(req: MobilePairIssueRequest, request: Request) -> dict[str, Any]:
        """Desktop operator-only: issue a fresh single-use pairing code and ISO SVG QR (#pair=...)."""
        eff_lang = _req_lang(req.lang, request)
        endpoints = _resolve_endpoints(eff_lang, request)
        options = endpoints.get("options") or []
        chosen = None
        if req.endpoint_id:
            chosen = next((o for o in options if o.get("id") == req.endpoint_id), None)
            if chosen is None:
                raise HTTPException(
                    status_code=400,
                    detail=(
                        f"Requested connection channel is unavailable or invalid ({req.endpoint_id}); silent fallback refused."
                        if eff_lang == "en"
                        else f"请求的连接通道不可用或无效（{req.endpoint_id}），已拒绝静默降级。"
                    ),
                )
        elif endpoints.get("recommended_option_id"):
            chosen = next((o for o in options if o.get("id") == endpoints["recommended_option_id"]), None)
        raw_code = secrets.token_urlsafe(24)
        meta = pipeline.store.create_mobile_pair_code(
            raw_code,
            device_label=req.device_label,
            ttl_seconds=req.ttl_seconds,
        )
        base_url = (chosen["base_url"] if chosen else endpoints["recommended_base_url"]).rstrip("/")
        selected_id = chosen["id"] if chosen else str(endpoints.get("recommended_option_id") or "")
        selected_mode = chosen["mode"] if chosen else str(endpoints.get("transport_mode") or "")
        selected_note = chosen["note"] if chosen else ""
        pair_url = f"{base_url}/mobile#pair={raw_code}"
        qr_data_uri = generate_qr_svg_data_uri(pair_url)
        return {
            "pair_url_display": f"{base_url}/mobile",
            "pair_url_copy": pair_url,
            "selected_endpoint_id": selected_id,
            "selected_mode": selected_mode,
            "selected_note": selected_note,
            "qr_svg_data_uri": qr_data_uri,
            "expires_at": meta["expires_at"],
            "ttl_seconds": meta["ttl_seconds"],
            "device_label": meta["device_label"],
            "endpoints": endpoints,
            "active_sessions": pipeline.store.list_mobile_sessions(),
            "voice_clients_connected": pipeline.voice_hub.active_clients,
        }

    @app.get("/api/mobile/sessions")
    def get_mobile_sessions(request: Request, lang: str | None = Query(None)) -> dict[str, Any]:
        endpoints = _resolve_endpoints(lang, request)
        return {
            "endpoints": endpoints,
            "sessions": pipeline.store.list_mobile_sessions(),
            "voice_clients_connected": pipeline.voice_hub.active_clients,
            "shortcut_token_configured": pipeline.shortcut_token_path.is_file(),
        }

    @app.delete("/api/mobile/sessions/{session_id}")
    def revoke_one_mobile_session(session_id: str) -> dict[str, Any]:
        if not pipeline.store.revoke_mobile_session(session_id):
            raise HTTPException(status_code=404, detail="Mobile session not found")
        return {"status": "revoked", "session_id": session_id}

    @app.post("/api/mobile/sessions/revoke-all")
    def revoke_all_mobile_sessions() -> dict[str, Any]:
        cnt = pipeline.store.revoke_all_mobile_sessions()
        return {"status": "revoked_all", "count": cnt}

    @app.post("/api/mobile/shortcut-token/rotate")
    def rotate_shortcut_token() -> dict[str, Any]:
        """Desktop operator-only: rotate read-only iOS Shortcut / MacroDroid voice token (prefer HTTPS endpoint)."""
        endpoints = _resolve_endpoints()
        tok = rotate_mobile_voice_token(pipeline.shortcut_token_path)
        https_base = (
            str(endpoints.get("tailscale_serve_url") or "").strip().rstrip("/")
            or (
                str(endpoints.get("recommended_base_url") or "").strip().rstrip("/")
                if str(endpoints.get("recommended_base_url") or "").startswith("https://")
                else ""
            )
        )
        base_url = https_base or endpoints["recommended_base_url"].rstrip("/")
        return {
            "shortcut_token": tok,
            "latest_json_url": f"{base_url}/api/voice/latest.json",
            "latest_mp3_url": f"{base_url}/api/voice/latest.mp3",
            "header_name": "X-ARGUS-SHORTCUT-TOKEN",
            "note": (
                "该令牌仅限只读访问最新语音播报 JSON/MP3，严禁用于管理接口，请优先通过 Tailscale HTTPS 调用，仅此一次明文显示。"
                if https_base
                else "警告：当前无 HTTPS 地址，请勿在不可信网络通过明文 HTTP 发送长期令牌。"
            ),
        }

    @app.post("/api/mobile/session")
    def exchange_mobile_pair_code(req: MobileSessionExchangeRequest, request: Request) -> JSONResponse:
        """Rate-limited atomic single-use pairing code -> HttpOnly SameSite=Strict session cookie."""
        # Key solely by socket client IP (never attacker-supplied headers) to prevent unbounded key spray
        rate_key = f"pair:{request.client.host if request.client else 'unknown'}"
        if not _check_rate_limit(_pair_fail_buckets, rate_key, limit=8, window_sec=300.0, record=False):
            return JSONResponse({"detail": "配对失败次数过多，请 5 分钟后再试"}, status_code=429)
        raw_session_secret = secrets.token_urlsafe(32)
        ua = request.headers.get("user-agent", "")[:200]
        ts_user = getattr(request.state, "tailscale_user", "") or ""
        is_https = getattr(request.state, "effective_scheme", "http") == "https"
        ttl_days = 7 if is_https else 1
        sess = pipeline.store.consume_mobile_pair_code_and_create_session(
            req.pair_code.strip(),
            raw_session_secret,
            user_agent=ua,
            tailscale_user=ts_user,
            session_ttl_days=ttl_days,
        )
        if not sess:
            _check_rate_limit(_pair_fail_buckets, rate_key, limit=8, window_sec=300.0, record=True)
            return JSONResponse({"detail": "配对码无效、已过期或已被使用，请在电脑端重新生成二维码"}, status_code=401)
        resp = JSONResponse({"status": "paired", "session": sess})
        resp.set_cookie(
            key=_MOBILE_COOKIE_NAME,
            value=raw_session_secret,
            max_age=ttl_days * 24 * 3600,
            httponly=True,
            secure=is_https,
            samesite="strict",
            path="/",
        )
        return resp

    @app.post("/api/mobile/session/logout")
    def logout_mobile_session(request: Request) -> JSONResponse:
        cookie_val = request.cookies.get(_MOBILE_COOKIE_NAME, "").strip()
        if cookie_val:
            pipeline.store.revoke_mobile_session_by_secret(cookie_val)
        resp = JSONResponse({"status": "logged_out"})
        resp.delete_cookie(_MOBILE_COOKIE_NAME, path="/")
        return resp

    @app.post("/api/mobile/feedback")
    def mobile_feedback(req: MobileFeedbackRequest, request: Request) -> dict[str, Any]:
        """Scoped mobile-companion feedback endpoint: records useful/not_interested and gently adapts profile weights."""
        sess = getattr(request.state, "mobile_session", None)
        rate_key = f"mfb:{sess['session_id'] if sess else (request.client.host if request.client else 'local')}"
        if not _check_rate_limit(_latest_rate_buckets, rate_key, limit=30, window_sec=60.0, record=True):
            raise HTTPException(status_code=429, detail="反馈过于频繁，请稍后再试")

        allowed_mobile_labels = {"saved", "not_interested", "ignored", "relevant", "irrelevant"}
        label_norm = req.label.strip().lower()
        if label_norm not in allowed_mobile_labels:
            raise HTTPException(status_code=400, detail="手机端仅支持 有用/不感兴趣/忽略 反馈标签")

        target_item_id = req.item_id.strip()
        if not target_item_id and req.broadcast_id.strip():
            rec = pipeline.store.get_voice_broadcast(req.broadcast_id.strip())
            if rec and isinstance(rec.get("item_ids"), list) and rec["item_ids"]:
                target_item_id = str(rec["item_ids"][0]).strip()
        if not target_item_id:
            raise HTTPException(status_code=400, detail="当前播报未绑定具体情报条目，无法提交反馈")

        try:
            return pipeline.record_feedback_and_adapt(
                target_item_id,
                label_norm,
                note=(req.note.strip() or "mobile_companion")[:240],
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="情报条目不存在") from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/voice/settings")
    def get_voice_settings(request: Request, lang: str | None = Query(None)) -> dict[str, Any]:
        pol = pipeline.settings.delivery
        eff_lang = _req_lang(lang, request)
        return {
            "language": normalize_language(pol.language),
            "effective_language": eff_lang,
            "voice_enabled": pol.voice_enabled,
            "voice_engine": normalize_voice_engine(pol.voice_engine),
            "voice_name": normalize_voice_name(pol.voice_name),
            "voice_rate": normalize_voice_rate(pol.voice_rate),
            "voice_address_title": pol.voice_address_title,
            "voice_auto_on_collect": pol.voice_auto_on_collect,
            "voice_min_tier": pol.voice_min_tier,
            "voice_catalog": ALLOWED_VOICES,
            "voice_catalog_meta": ALLOWED_VOICES_META,
            "voice_clients_connected": pipeline.voice_hub.active_clients,
            "privacy_notice": (
                "Using Microsoft Edge Neural TTS online synthesis (sends sanitized summary text only; zero keys or raw credentials). "
                'Switch to "Browser Speech Only (Zero Cloud)" anytime in Desktop Memory & Ops.'
                if eff_lang == "en"
                else (
                    "当前使用微软 Edge 神经语音在线合成（仅发送脱敏中文播报摘要，不含任何密钥或原文凭据）；"
                    "可在桌面「记忆与运维」随时切换为“仅本地浏览器语音（零云端发送）”。"
                )
            ),
        }

    @app.get("/api/voice/broadcasts")
    def list_voice_broadcasts(
        limit: int = Query(20, ge=1, le=50),
        lang: str | None = Query(None),
    ) -> list[dict[str, Any]]:
        eff_filter = normalize_language(lang) if (lang and lang.strip()) else None
        rows = pipeline.store.list_voice_broadcasts(limit=limit, language=eff_filter)
        for r in rows:
            r["audio_url"] = f"/api/voice/broadcasts/{r['broadcast_id']}/audio" if r.get("audio_ready") else ""
        return rows

    @app.get("/api/voice/latest.json")
    async def latest_voice_json(request: Request, lang: str | None = Query(None)) -> dict[str, Any]:
        sess = getattr(request.state, "mobile_session", None)
        rate_key = f"latest:{sess['session_id'] if sess else (request.client.host if request.client else 'local')}"
        if not _check_rate_limit(_latest_rate_buckets, rate_key, limit=30, window_sec=60.0, record=True):
            raise HTTPException(status_code=429, detail="请求过于频繁，请稍后再试")
        eff_lang = _req_lang(lang, request)
        latest = pipeline.store.latest_voice_broadcast(language=eff_lang)
        if latest is None:
            async with _latest_voice_lock:
                latest = pipeline.store.latest_voice_broadcast(language=eff_lang)
                if latest is None:
                    latest = await pipeline.broadcast_voice_for_lens_async(max_items=4, lang=eff_lang)
        out = dict(latest)
        out["audio_url"] = f"/api/voice/broadcasts/{out['broadcast_id']}/audio" if out.get("audio_ready") else ""
        return out

    @app.get("/api/voice/latest.mp3")
    async def latest_voice_mp3(request: Request, lang: str | None = Query(None)) -> Response:
        sess = getattr(request.state, "mobile_session", None)
        rate_key = f"latest:{sess['session_id'] if sess else (request.client.host if request.client else 'local')}"
        if not _check_rate_limit(_latest_rate_buckets, rate_key, limit=30, window_sec=60.0, record=True):
            raise HTTPException(status_code=429, detail="请求过于频繁，请稍后再试")
        eff_lang = _req_lang(lang, request)
        latest = pipeline.store.latest_voice_broadcast(language=eff_lang)
        if latest is None:
            async with _latest_voice_lock:
                latest = pipeline.store.latest_voice_broadcast(language=eff_lang)
                if latest is None:
                    latest = await pipeline.broadcast_voice_for_lens_async(max_items=4, lang=eff_lang)
        fname = str(latest.get("audio_filename") or "")
        if not latest.get("audio_ready") or not _SAFE_AUDIO_FILE_RE.fullmatch(fname):
            raise HTTPException(status_code=404, detail="Audio MP3 unavailable (browser_only mode or TTS offline)")
        fpath = (pipeline.voice_cache_dir / fname).resolve()
        if not fpath.is_file() or fpath.parent != pipeline.voice_cache_dir.resolve():
            raise HTTPException(status_code=404, detail="Cached audio file not found")
        return FileResponse(fpath, media_type="audio/mpeg", filename=f"argus-{latest['broadcast_id']}.mp3")

    @app.get("/api/voice/broadcasts/{broadcast_id}/audio")
    def get_voice_broadcast_audio(broadcast_id: str) -> Response:
        rec = pipeline.store.get_voice_broadcast(broadcast_id)
        if rec is None:
            raise HTTPException(status_code=404, detail="Broadcast not found")
        fname = str(rec.get("audio_filename") or "")
        if not rec.get("audio_ready") or not _SAFE_AUDIO_FILE_RE.fullmatch(fname):
            raise HTTPException(status_code=404, detail="Audio MP3 unavailable for this broadcast")
        fpath = (pipeline.voice_cache_dir / fname).resolve()
        if not fpath.is_file() or fpath.parent != pipeline.voice_cache_dir.resolve():
            raise HTTPException(status_code=404, detail="Cached audio file missing")
        return FileResponse(fpath, media_type="audio/mpeg", filename=f"argus-{broadcast_id}.mp3")

    @app.post("/api/voice/speak")
    async def trigger_voice_speak(req: VoiceSpeakRequest, request: Request) -> dict[str, Any]:
        eff_lang = _req_lang(req.lang, request)
        sess = getattr(request.state, "mobile_session", None)
        rate_key = f"speak:{sess['session_id'] if sess else (request.client.host if request.client else 'local')}"
        if not _check_rate_limit(_speak_rate_buckets, rate_key, limit=12, window_sec=60.0, record=True):
            raise HTTPException(
                status_code=429,
                detail="Voice broadcast rate limit reached; try again shortly" if eff_lang == "en" else "语音播报触发过于频繁，请稍后再试",
            )
        if req.item_id:
            it = pipeline.store.get_item(req.item_id)
            if it is None:
                raise HTTPException(status_code=404, detail="Item not found")
            rec = await pipeline.broadcast_voice_for_items_async([it], kind="item", max_items=1, lang=eff_lang)
        elif req.brief_id:
            br = pipeline.store.get_briefing(req.brief_id)
            if br is None:
                raise HTTPException(status_code=404, detail="Briefing not found")
            rec = await pipeline.broadcast_voice_for_brief_async(br, lang=eff_lang)
        else:
            try:
                rec = await pipeline.broadcast_voice_for_lens_async(
                    lens_id=req.lens_id,
                    criteria=req.criteria,
                    max_items=req.max_items,
                    lang=eff_lang,
                )
            except ValueError as exc:
                raise HTTPException(status_code=404, detail=str(exc)) from exc
        rec["audio_url"] = f"/api/voice/broadcasts/{rec['broadcast_id']}/audio" if rec.get("audio_ready") else ""
        return rec

    @app.get("/api/voice/stream")
    async def voice_sse_stream(request: Request) -> StreamingResponse:
        """Real-time SSE stream pushing new voice broadcasts with Last-Event-ID catchup and heartbeat."""
        last_event_id = request.headers.get("last-event-id", "").strip()
        q = pipeline.voice_hub.subscribe()

        async def _gen():
            try:
                yield "retry: 4000\n"
                hello = {
                    "type": "connected",
                    "clients": pipeline.voice_hub.active_clients,
                    "voice_engine": normalize_voice_engine(pipeline.settings.delivery.voice_engine),
                }
                yield f"event: status\ndata: {json.dumps(hello, ensure_ascii=False)}\n\n"
                # Catch up any missed broadcasts since Last-Event-ID (bounded to last 5)
                if last_event_id:
                    recent = list(reversed(pipeline.store.list_voice_broadcasts(limit=6)))
                    seen_marker = False
                    for b in recent:
                        if b["broadcast_id"] == last_event_id:
                            seen_marker = True
                            continue
                        if seen_marker:
                            b_copy = dict(b)
                            b_copy["audio_url"] = (
                                f"/api/voice/broadcasts/{b_copy['broadcast_id']}/audio" if b_copy.get("audio_ready") else ""
                            )
                            yield (
                                f"id: {b_copy['broadcast_id']}\n"
                                f"event: broadcast\n"
                                f"data: {json.dumps(b_copy, ensure_ascii=False)}\n\n"
                            )
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        ev = await asyncio.wait_for(q.get(), timeout=20.0)
                    except asyncio.TimeoutError:
                        yield ": keepalive\n\n"
                        continue
                    if ev.get("type") == "broadcast" and isinstance(ev.get("broadcast"), dict):
                        b_copy = dict(ev["broadcast"])
                        b_copy["audio_url"] = (
                            f"/api/voice/broadcasts/{b_copy['broadcast_id']}/audio" if b_copy.get("audio_ready") else ""
                        )
                        yield (
                            f"id: {b_copy['broadcast_id']}\n"
                            f"event: broadcast\n"
                            f"data: {json.dumps(b_copy, ensure_ascii=False)}\n\n"
                        )
            finally:
                pipeline.voice_hub.unsubscribe(q)

        return StreamingResponse(
            _gen(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache, no-store",
                "X-Accel-Buffering": "no",
            },
        )

    from .mt.app import register_mt_routes

    mt_db_url = os.getenv(
        "ARGUS_MT_DATABASE_URL",
        f"sqlite:///{(pipeline.settings.db_path.parent / 'argus_mt.sqlite3').as_posix()}",
    )
    register_mt_routes(
        app,
        database_url=mt_db_url,
        seed_samples=True,
        mount_static=True,
        add_healthz=False,
    )

    return app
