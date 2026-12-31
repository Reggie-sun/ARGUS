"""ARGUS Route B × AURELIS Multi-Tenant FastAPI Application (`argus-app.service`).

Mount behind `aurelisapi.com` Nginx edge at `/intel` and `/api/intel/*`:
- Public read-only showcase (`/api/intel/public/*`) reads strictly from
  allowlisted public global items (zero tenant data).
- Every private endpoint (`/api/intel/me`, `/api/intel/radars*`) performs live
  per-request AURELIS browser-session introspection (`credential_kind == "session"`,
  PATs rejected, zero positive auth cache, fail-closed) and responds with
  `Cache-Control: private, no-store` and `Vary: Authorization`.
"""

from __future__ import annotations

import ipaddress
import os
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from ..config import resolve_aurelis_api_key
from ..doc_profile import (
    DocumentExtractionError,
    DocumentTooLargeError,
    MAX_MULTIPART_OVERHEAD_BYTES,
    MAX_PERSONAL_DOC_BYTES,
    extract_work_context_for_tenant_async,
    parse_multipart_upload_in_memory,
)
from .auth import AurelisHttpSessionVerifier, SessionVerifier, require_aurelis_session
from .briefings import (
    BriefingBusyError,
    BriefingUsageUnknownError,
    build_public_briefing_dto,
    compute_next_schedule_run_utc,
    generate_radar_briefing_async,
)
from .catalog import list_starter_packs_public, seed_catalog_into_store, seed_public_showcase_samples
from .evolution import process_tenant_feedback
from .llm_gateway import (
    AURELIS_CANONICAL_BASE_URL,
    AURELIS_DEFAULT_MODEL,
    AURELIS_RECOMMENDED_MODELS,
    KeyEncryptionError,
    TenantKeyCipher,
    mask_api_key,
    normalize_gateway_config,
    test_tenant_gateway_connection_async,
)
from .market_automation import register_phase2c_market_routes
from .market_calendar import CommercialLicensePolicy, MarketDataProvider, load_market_provider_from_env
from .market_data import (
    ALL_DOMESTIC_SYMBOLS,
    CN_FUTURES_CATALOG,
    CN_FUTURES_MARKET_LICENSE_POLICY,
    DEFAULT_14_SYMBOLS,
    generate_cn_futures_strength_ranking_async,
    generate_cn_futures_wechat_brief_async,
    list_futures_catalog_public,
    list_futures_sectors_public,
    validate_and_normalize_symbols,
)
from .market_delivery import EmailDeliveryAdapter, FeishuDeliveryAdapter, WxPusherDeliveryAdapter
from .models import (
    AurelisSessionIdentity,
    BriefingGenerateRequest,
    BriefingScheduleUpdateRequest,
    EvolutionSuggestionAction,
    MarketBriefRequest,
    OnboardingDraftRequest,
    RadarActivateRequest,
    StrengthRankingRequest,
    TenantContextProfileRequest,
    TenantFeedbackRequest,
    TenantLLMConfigRequest,
    TenantLLMTestRequest,
    TrendSynthesisRequest,
    quota_for_plan,
)
from .onboarding import create_radar_draft_async, score_global_items_for_radar
from .store import LLMConfigVersionConflictError, MultiTenantStore, QuotaExceededError
from .trends import (
    build_live_trend_preview,
    build_public_showcase_synthesis,
    synthesize_personalized_trends_async,
)

STATIC_DIR = Path(__file__).resolve().parents[1] / "static"

INTEL_CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'"
)


class _DevLocalLoginRequest(BaseModel):
    account: str = Field(default="alice", max_length=32)


def _is_loopback_client(request: Request) -> bool:
    host = (request.client.host if request.client else "").strip().strip("[]")
    if not host:
        return False
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


class _DevLocalSessionVerifier:
    """Wraps real AURELIS verifier with in-memory loopback-only dev tokens when explicitly enabled."""

    def __init__(self, inner: SessionVerifier) -> None:
        self._inner = inner
        self._tokens: dict[str, AurelisSessionIdentity] = {}

    def issue(self, account: str) -> tuple[str, AurelisSessionIdentity]:
        acct = (account or "alice").strip().lower()
        if acct == "bob":
            identity = AurelisSessionIdentity(
                user_id=202,
                tenant_id="personal:202",
                username="bob",
                display_name="Bob (Pro 体验账号)",
                role=1,
                group="vip",
                plan_tier="pro",
                session_id="dev-sid-bob-" + secrets.token_hex(6),
                credential_kind="session",
            )
        else:
            identity = AurelisSessionIdentity(
                user_id=101,
                tenant_id="personal:101",
                username="alice",
                display_name="Alice (Standard 体验账号)",
                role=1,
                group="default",
                plan_tier="standard",
                session_id="dev-sid-alice-" + secrets.token_hex(6),
                credential_kind="session",
            )
        tok = "dev-local-" + secrets.token_urlsafe(24)
        self._tokens[tok] = identity
        return tok, identity

    def revoke(self, token: str) -> None:
        self._tokens.pop(token, None)

    def is_dev_issued(self, identity: AurelisSessionIdentity) -> bool:
        return any(
            v.session_id == identity.session_id and v.tenant_id == identity.tenant_id
            for v in self._tokens.values()
        )

    async def verify_bearer(self, bearer_token: str) -> AurelisSessionIdentity:
        if bearer_token in self._tokens:
            return self._tokens[bearer_token]
        return await self._inner.verify_bearer(bearer_token)


def register_mt_routes(
    app: FastAPI,
    *,
    store: MultiTenantStore | None = None,
    verifier: SessionVerifier | None = None,
    database_url: str | None = None,
    seed_samples: bool = True,
    key_enc_secret: str | None = None,
    managed_aurelis_api_key: str | None = None,
    llm_transport: httpx.AsyncBaseTransport | None = None,
    dev_local_auth: bool | None = None,
    allowed_market_brief_tenants: set[str] | list[str] | None = None,
    market_provider: MarketDataProvider | None = None,
    market_provider_policies: dict[str, CommercialLicensePolicy] | None = None,
    market_email_adapter: EmailDeliveryAdapter | None = None,
    market_wxpusher_adapter: WxPusherDeliveryAdapter | None = None,
    market_feishu_adapter: FeishuDeliveryAdapter | None = None,
    mount_static: bool = True,
    add_healthz: bool = False,
) -> FastAPI:
    db_url = database_url or os.getenv("ARGUS_MT_DATABASE_URL", "sqlite:///data/argus_mt.sqlite3")
    mt_store = store or MultiTenantStore(db_url)
    base_verifier: SessionVerifier = verifier or AurelisHttpSessionVerifier()
    enable_dev_auth = (
        bool(dev_local_auth)
        if dev_local_auth is not None
        else os.getenv("ARGUS_MT_DEV_LOCAL_AUTH", "").strip().lower() in {"1", "true", "yes"}
    )
    if allowed_market_brief_tenants is not None:
        market_brief_allowlist = {str(t).strip() for t in allowed_market_brief_tenants if str(t).strip()}
    else:
        raw_allow = os.getenv("ARGUS_CN_FUTURES_ALLOWED_TENANTS", "")
        market_brief_allowlist = {t.strip() for t in raw_allow.split(",") if t.strip()}
    dev_verifier = _DevLocalSessionVerifier(base_verifier) if enable_dev_auth else None
    session_verifier: SessionVerifier = dev_verifier if dev_verifier is not None else base_verifier
    key_cipher = TenantKeyCipher(master_secret=key_enc_secret)
    platform_aurelis_key = (
        managed_aurelis_api_key
        if managed_aurelis_api_key is not None
        else resolve_aurelis_api_key()
    )

    seed_catalog_into_store(mt_store)
    if seed_samples:
        seed_public_showcase_samples(mt_store)

    app.state.mt_store = mt_store
    app.state.session_verifier = session_verifier
    app.state.key_cipher = key_cipher

    def _effective_quota(identity: AurelisSessionIdentity) -> Any:
        cfg = mt_store.get_tenant_llm_config(identity.tenant_id)
        unlimited_env = os.getenv("ARGUS_MT_UNLIMITED_QUOTAS", "").strip().lower() in {"1", "true", "yes"}
        return quota_for_plan(
            identity.plan_tier,
            llm_mode=str(cfg["mode"]) if cfg else "aurelis_managed",
            has_own_key=bool(cfg and cfg.get("has_api_key")),
            unlimited_override=unlimited_env,
        )

    def _sync_entitlement(identity: AurelisSessionIdentity, policy: Any) -> None:
        """Persist authoritative session-derived entitlement for background worker consumption."""
        mt_store.sync_tenant_entitlement(
            identity.tenant_id,
            plan_tier=identity.plan_tier,
            daily_briefing_limit=int(policy.daily_briefing_limit),
            max_active_schedules=int(policy.max_active_briefing_schedules),
            daily_cost_cap_usd=float(policy.daily_cost_cap_usd),
            entitlement_source="aurelis_session",
        )

    def _public_llm_config_dto(cfg: dict[str, Any] | None) -> dict[str, Any]:
        if cfg is None:
            return {
                "mode": "aurelis_managed",
                "base_url": AURELIS_CANONICAL_BASE_URL,
                "model": AURELIS_DEFAULT_MODEL,
                "has_api_key": False,
                "api_key_masked": "",
                "managed_available": bool(platform_aurelis_key),
                "encryption_ready": key_cipher.configured,
                "last_test_ok": None,
                "last_test_message": "",
                "last_test_at": "",
                "updated_at": "",
                "recommended_aurelis_models": list(AURELIS_RECOMMENDED_MODELS),
            }
        is_managed = cfg["mode"] == "aurelis_managed"
        return {
            "mode": cfg["mode"],
            "base_url": AURELIS_CANONICAL_BASE_URL if is_managed else cfg["base_url"],
            "model": AURELIS_DEFAULT_MODEL if is_managed else cfg["model"],
            "has_api_key": bool(cfg["has_api_key"]),
            "api_key_masked": cfg["api_key_masked"],
            "managed_available": bool(platform_aurelis_key),
            "encryption_ready": key_cipher.configured,
            "last_test_ok": cfg["last_test_ok"],
            "last_test_message": cfg["last_test_message"],
            "last_test_at": cfg["last_test_at"],
            "updated_at": str(cfg.get("updated_at") or ""),
            "recommended_aurelis_models": list(AURELIS_RECOMMENDED_MODELS),
        }

    def _resolve_tenant_llm_runtime(tenant_id: str) -> dict[str, Any] | None:
        cfg = mt_store.get_tenant_llm_config(tenant_id)
        if cfg is None or cfg["mode"] == "aurelis_managed":
            if not platform_aurelis_key:
                return None
            return {
                "mode": "aurelis_managed",
                "base_url": AURELIS_CANONICAL_BASE_URL,
                "model": AURELIS_DEFAULT_MODEL,
                "api_key": platform_aurelis_key,
                "transport": llm_transport,
            }
        ct = cfg.get("api_key_ciphertext") or ""
        if not ct:
            return None
        try:
            key = key_cipher.decrypt(tenant_id, ct)
        except KeyEncryptionError:
            return None
        return {
            "mode": cfg["mode"],
            "base_url": cfg["base_url"],
            "model": cfg["model"],
            "api_key": key,
            "transport": llm_transport,
        }

    if mount_static and STATIC_DIR.is_dir():
        app.mount("/intel/static", StaticFiles(directory=str(STATIC_DIR)), name="intel-static")

    @app.middleware("http")
    async def intel_cache_and_csp_middleware(request: Request, call_next) -> Response:
        response = await call_next(request)
        path = request.url.path
        if path == "/intel" or path.startswith("/intel/") or path.startswith("/api/intel/"):
            response.headers.setdefault("X-Content-Type-Options", "nosniff")
            response.headers.setdefault("X-Frame-Options", "DENY")
            response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        if path == "/intel" or path.startswith("/intel/"):
            response.headers["Content-Security-Policy"] = INTEL_CSP_POLICY
        if path.startswith("/api/intel/public/"):
            response.headers["Cache-Control"] = "public, max-age=60"
        elif path.startswith("/api/intel/") or path == "/intel" or path.startswith("/intel/onboarding"):
            response.headers["Cache-Control"] = "private, no-store"
            response.headers["Pragma"] = "no-cache"
            response.headers["Vary"] = "Authorization"
        return response

    if add_healthz:
        @app.get("/healthz")
        def healthz() -> dict[str, Any]:
            return {"status": "ok", "mode": "multi-tenant-aurelis", "backend": mt_store.backend}

    @app.get("/intel")
    @app.get("/intel/onboarding")
    def intel_page() -> Response:
        page = STATIC_DIR / "intel.html"
        if not page.is_file():
            raise HTTPException(status_code=404, detail="intel.html not found")
        return FileResponse(page, media_type="text/html; charset=utf-8")

    # ------------------------------------------------------------------
    # Public Read-Only Showcase Surface (Zero Tenant Data)
    # ------------------------------------------------------------------

    @app.get("/api/intel/public/packs")
    def public_packs() -> dict[str, Any]:
        return {
            "packs": list_starter_packs_public(),
            "signin_url": "/sign-in?redirect=/intel/onboarding",
            "aurelis_portal_signin_url": "https://aurelisapi.com/sign-in?redirect=/intel/onboarding",
            "dev_local_auth": enable_dev_auth,
        }

    @app.get("/api/intel/public/futures-catalog")
    def public_futures_catalog() -> dict[str, Any]:
        return {
            "instruments": list_futures_catalog_public(),
            "sectors": list_futures_sectors_public(),
            "default_symbols": list(DEFAULT_14_SYMBOLS),
            "all_domestic_symbols": list(ALL_DOMESTIC_SYMBOLS),
            "license_scope": CN_FUTURES_MARKET_LICENSE_POLICY.license_class,
            "access_policy": "allowlisted_internal_team_only",
        }

    if dev_verifier is not None:
        @app.post("/api/intel/dev/login")
        def dev_local_login(req: _DevLocalLoginRequest, request: Request) -> dict[str, Any]:
            if not _is_loopback_client(request):
                raise HTTPException(status_code=403, detail="Local dev login is restricted to loopback")
            tok, ident = dev_verifier.issue(req.account)
            return {
                "access_token": tok,
                "token_type": "Bearer",
                "identity": {
                    "user_id": ident.user_id,
                    "tenant_id": ident.tenant_id,
                    "username": ident.username,
                    "display_name": ident.display_name,
                    "plan_tier": ident.plan_tier,
                },
            }

        @app.post("/api/intel/dev/logout")
        def dev_local_logout(request: Request) -> dict[str, Any]:
            if not _is_loopback_client(request):
                raise HTTPException(status_code=403, detail="Local dev logout is restricted to loopback")
            auth_hdr = request.headers.get("Authorization", "")
            if auth_hdr.lower().startswith("bearer "):
                dev_verifier.revoke(auth_hdr[7:].strip())
            return {"status": "logged_out"}

    @app.get("/api/intel/public/showcase")
    def public_showcase(limit: int = Query(10, ge=1, le=24)) -> dict[str, Any]:
        items = mt_store.list_public_showcase_items(limit=limit)
        return {
            "showcase_title": "AI 最前沿与 Coding Agent · 公开样板雷达",
            "mode": "public-showcase",
            "overall_synthesis": build_public_showcase_synthesis(items),
            "cta": {
                "title": "想要你自己的专属方向？30 秒自动打造个人情报台",
                "signin_url": "/sign-in?redirect=/intel/onboarding",
            },
            "items": items,
        }

    # ------------------------------------------------------------------
    # Authenticated Per-Tenant Multi-Radar Surface (Live AURELIS Session)
    # ------------------------------------------------------------------

    @app.get("/api/intel/me")
    async def get_me(request: Request) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        policy = _effective_quota(identity)
        _sync_entitlement(identity, policy)
        mt_store.prune_expired_drafts(identity.tenant_id)
        radars = mt_store.list_radars(identity.tenant_id, include_drafts=True)
        usage = mt_store.get_daily_quota_usage(identity.tenant_id)
        return {
            "identity": {
                "user_id": identity.user_id,
                "tenant_id": identity.tenant_id,
                "username": identity.username,
                "display_name": identity.display_name or identity.username,
                "plan_tier": identity.plan_tier,
                "group": identity.group,
            },
            "quota_policy": policy.model_dump(mode="json"),
            "quota_usage_today": usage,
            "daily_briefing_budget": mt_store.get_daily_budget(identity.tenant_id),
            "llm_config": _public_llm_config_dto(mt_store.get_tenant_llm_config(identity.tenant_id)),
            "context_profile": mt_store.get_tenant_context_profile(identity.tenant_id),
            "radars": radars,
        }

    # ------------------------------------------------------------------
    # Self-Filled Tenant Personal Context Profile ("Who I am & What I'm Building")
    # ------------------------------------------------------------------

    @app.get("/api/intel/profile")
    async def get_context_profile(request: Request) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        return {"context_profile": mt_store.get_tenant_context_profile(identity.tenant_id)}

    @app.put("/api/intel/profile")
    async def update_context_profile(req: TenantContextProfileRequest, request: Request) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        saved = mt_store.upsert_tenant_context_profile(
            identity.tenant_id,
            role_title=req.role_title,
            current_projects=req.current_projects,
            current_goals=req.current_goals,
            focus_entities=req.focus_entities,
            constraints_or_risks=req.constraints_or_risks,
        )
        return {"status": "saved", "context_profile": saved}

    @app.post("/api/intel/profile/parse-document")
    async def parse_tenant_context_document(request: Request) -> dict[str, Any]:
        # 1. Authenticate BEFORE reading or parsing any upload body bytes
        identity = await require_aurelis_session(request, session_verifier)

        # 2. Enforce strict in-memory body ceiling (zero Starlette SpooledTemporaryFile disk spill)
        max_body = MAX_PERSONAL_DOC_BYTES + MAX_MULTIPART_OVERHEAD_BYTES
        cl_raw = (request.headers.get("content-length") or "").strip()
        if cl_raw.isdigit() and int(cl_raw) > max_body:
            raise HTTPException(
                status_code=413,
                detail=f"文件体积超过上限（最大支持 {MAX_PERSONAL_DOC_BYTES // (1024 * 1024)} MB）。",
            )
        chunks: list[bytes] = []
        total = 0
        async for chunk in request.stream():
            if not chunk:
                continue
            total += len(chunk)
            if total > max_body:
                raise HTTPException(
                    status_code=413,
                    detail=f"文件体积超过上限（最大支持 {MAX_PERSONAL_DOC_BYTES // (1024 * 1024)} MB）。",
                )
            chunks.append(chunk)
        body = b"".join(chunks)

        try:
            raw_bytes, filename, fields = parse_multipart_upload_in_memory(
                request.headers.get("content-type", ""),
                body,
                max_file_bytes=MAX_PERSONAL_DOC_BYTES,
            )
        except DocumentTooLargeError as exc:
            raise HTTPException(status_code=413, detail=str(exc)) from exc
        except DocumentExtractionError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        lang = (fields.get("lang") or "zh-CN")[:16]
        use_llm = (fields.get("use_llm") or "true").strip().lower() not in {"0", "false", "no", "off"}
        llm_runtime = _resolve_tenant_llm_runtime(identity.tenant_id) if use_llm else None
        try:
            return await extract_work_context_for_tenant_async(
                raw_bytes,
                filename,
                llm_runtime=llm_runtime,
                use_llm=use_llm,
                lang=lang,
            )
        except DocumentExtractionError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    # ------------------------------------------------------------------
    # Per-Tenant LLM Gateway Settings (AURELIS Official / BYOK Custom)
    # ------------------------------------------------------------------

    @app.get("/api/intel/llm-config")
    async def get_llm_config(request: Request) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        cfg = mt_store.get_tenant_llm_config(identity.tenant_id)
        return {"llm_config": _public_llm_config_dto(cfg)}

    @app.put("/api/intel/llm-config")
    async def update_llm_config(req: TenantLLMConfigRequest, request: Request) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        try:
            safe_base, safe_model = normalize_gateway_config(
                mode=req.mode,
                base_url=req.base_url,
                model=req.model,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        existing = mt_store.get_tenant_llm_config(identity.tenant_id)
        raw_key = (req.api_key or "").strip()

        ciphertext = ""
        masked = ""
        if req.mode == "aurelis_managed":
            ciphertext = ""
            masked = ""
        elif raw_key:
            try:
                ciphertext = key_cipher.encrypt(identity.tenant_id, raw_key)
            except KeyEncryptionError as exc:
                raise HTTPException(status_code=503, detail=str(exc)) from exc
            masked = mask_api_key(raw_key)
        elif req.clear_api_key:
            raise HTTPException(status_code=400, detail="API Key is required for aurelis_user_key / custom_byok mode")
        else:
            # Reuse saved encrypted key ONLY when BOTH mode and normalized base_url match (prevent cross-gateway key exfiltration!)
            if (
                existing
                and existing.get("api_key_ciphertext")
                and existing.get("mode") == req.mode
                and existing.get("base_url") == safe_base
            ):
                ciphertext = str(existing["api_key_ciphertext"])
                masked = str(existing["api_key_masked"])
            else:
                raise HTTPException(
                    status_code=400,
                    detail="Switching gateway mode or base_url requires explicitly providing the target gateway API Key",
                )

        try:
            saved = mt_store.upsert_tenant_llm_config(
                identity.tenant_id,
                mode=req.mode,
                base_url=safe_base,
                model=safe_model,
                api_key_ciphertext=ciphertext,
                api_key_masked=masked,
                expected_updated_at=req.expected_updated_at,
                require_confirm_clear_saved_key=True,
                confirm_clear_saved_key=bool(req.confirm_clear_saved_key or req.clear_api_key),
            )
        except LLMConfigVersionConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {
            "status": "saved",
            "llm_config": _public_llm_config_dto(saved),
            "quota_policy": _effective_quota(identity).model_dump(mode="json"),
        }

    @app.post("/api/intel/llm-config/test")
    async def test_llm_config(req: TenantLLMTestRequest, request: Request) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        existing = mt_store.get_tenant_llm_config(identity.tenant_id)
        eff_mode = req.mode or (existing["mode"] if existing else "aurelis_managed")
        eff_base = req.base_url if req.base_url is not None else (existing["base_url"] if existing else AURELIS_CANONICAL_BASE_URL)
        eff_model = req.model if req.model is not None else (existing["model"] if existing else AURELIS_DEFAULT_MODEL)

        try:
            safe_base, safe_model = normalize_gateway_config(
                mode=eff_mode,
                base_url=eff_base,
                model=eff_model,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        # Resolve quota against the ACTUAL effective gateway mode being probed so a BYOK user
        # cannot bypass platform managed key limits by passing `mode="aurelis_managed"`!
        unlimited_env = os.getenv("ARGUS_MT_UNLIMITED_QUOTAS", "").strip().lower() in {"1", "true", "yes"}
        eff_quota = quota_for_plan(
            identity.plan_tier,
            llm_mode=eff_mode,
            has_own_key=(eff_mode in {"aurelis_user_key", "custom_byok"}),
            unlimited_override=unlimited_env,
        )
        try:
            mt_store.reserve_quota(
                identity.tenant_id,
                operation="llm_test",
                daily_limit=eff_quota.daily_llm_test_limit,
                units=1,
            )
        except QuotaExceededError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc

        provided_key = (req.api_key or "").strip()
        if eff_mode == "aurelis_managed":
            eff_key = platform_aurelis_key
        elif provided_key:
            eff_key = provided_key
        elif (
            existing
            and existing.get("api_key_ciphertext")
            and existing.get("mode") == eff_mode
            and existing.get("base_url") == safe_base
        ):
            try:
                eff_key = key_cipher.decrypt(identity.tenant_id, str(existing["api_key_ciphertext"]))
            except KeyEncryptionError as exc:
                raise HTTPException(status_code=503, detail=str(exc)) from exc
        else:
            raise HTTPException(
                status_code=400,
                detail="Testing a new gateway mode or base_url requires providing its API Key",
            )

        result = await test_tenant_gateway_connection_async(
            mode=eff_mode,
            base_url=safe_base,
            model=safe_model,
            api_key=eff_key,
            transport=llm_transport,
        )
        # Only record test metadata when probing the EXACT saved configuration (no unsaved key/model override)
        # and guard conditionally on config version so stale tests cannot pollute newer configs.
        existing_eff_model = (
            AURELIS_DEFAULT_MODEL
            if existing and existing.get("mode") == "aurelis_managed"
            else (existing.get("model") if existing else "")
        )
        if (
            existing
            and not provided_key
            and existing.get("mode") == eff_mode
            and existing.get("base_url") == safe_base
            and existing_eff_model == safe_model
        ):
            mt_store.record_tenant_llm_test_result(
                identity.tenant_id,
                ok=bool(result["ok"]),
                message=str(result["message"]),
                expected_updated_at=str(existing.get("updated_at") or ""),
            )
        return {"test_result": result}

    @app.post("/api/intel/radars/draft")
    async def create_radar_draft(req: OnboardingDraftRequest, request: Request) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        policy = _effective_quota(identity)
        llm_runtime = _resolve_tenant_llm_runtime(identity.tenant_id)
        try:
            draft = await create_radar_draft_async(
                store=mt_store,
                tenant_id=identity.tenant_id,
                req=req,
                quota_policy=policy,
                llm_runtime=llm_runtime,
            )
        except QuotaExceededError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        except ValueError as exc:
            msg = str(exc)
            if "facet" in msg.lower() or "option_id" in msg.lower():
                raise HTTPException(status_code=400, detail=msg) from exc
            raise HTTPException(status_code=409, detail=msg) from exc
        return {
            "status": "draft_ready",
            "draft": draft,
            "quota_usage_today": mt_store.get_daily_quota_usage(identity.tenant_id),
        }

    @app.delete("/api/intel/radars/{radar_id}/draft")
    async def cancel_radar_draft(radar_id: str, request: Request) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        deleted = mt_store.delete_radar_draft(identity.tenant_id, radar_id)
        if not deleted:
            raise HTTPException(status_code=404, detail="Draft radar not found")
        return {"status": "cancelled", "radar_id": radar_id}

    @app.post("/api/intel/radars/{radar_id}/activate")
    async def activate_radar_draft(radar_id: str, req: RadarActivateRequest, request: Request) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        policy = _effective_quota(identity)
        try:
            detail = mt_store.activate_radar_draft(
                identity.tenant_id,
                radar_id,
                max_active_radars=policy.max_active_radars,
                radar_name_override=req.radar_name,
                topics_override=req.topics,
                muted_keywords_override=req.muted_keywords,
                selected_binding_ids=req.selected_binding_ids,
                idempotency_key=req.idempotency_key,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="Radar draft not found") from exc
        except QuotaExceededError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        except ValueError as exc:
            msg = str(exc)
            if "facet" in msg.lower() or "option_id" in msg.lower():
                raise HTTPException(status_code=400, detail=msg) from exc
            raise HTTPException(status_code=409, detail=msg) from exc

        scored = score_global_items_for_radar(mt_store, identity.tenant_id, radar_id)
        return {
            "status": "activated",
            "scored_items": scored,
            "radar": detail,
        }

    @app.get("/api/intel/radars")
    async def list_radars(request: Request, include_drafts: bool = Query(True)) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        return {"radars": mt_store.list_radars(identity.tenant_id, include_drafts=include_drafts)}

    @app.get("/api/intel/radars/{radar_id}")
    async def get_radar(radar_id: str, request: Request) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        detail = mt_store.get_radar_detail(identity.tenant_id, radar_id)
        if detail is None:
            raise HTTPException(status_code=404, detail="Radar not found")
        detail["suggestions"] = mt_store.list_evolution_suggestions(identity.tenant_id, radar_id)
        return {"radar": detail}

    @app.get("/api/intel/radars/{radar_id}/feed")
    async def get_radar_feed(
        radar_id: str,
        request: Request,
        limit: int = Query(30, ge=1, le=80),
        refresh_scores: bool = Query(False),
    ) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        detail = mt_store.get_radar_detail(identity.tenant_id, radar_id)
        if detail is None:
            raise HTTPException(status_code=404, detail="Radar not found")
        if detail["status"] != "active":
            raise HTTPException(status_code=409, detail="Radar must be activated before reading feed")
        if refresh_scores:
            score_global_items_for_radar(mt_store, identity.tenant_id, radar_id)
        items = mt_store.list_radar_feed(identity.tenant_id, radar_id, limit=limit)
        if not items:
            score_global_items_for_radar(mt_store, identity.tenant_id, radar_id)
            items = mt_store.list_radar_feed(identity.tenant_id, radar_id, limit=limit)
        latest_reports = mt_store.list_tenant_trend_reports(identity.tenant_id, radar_id, limit=1)
        latest_report = latest_reports[0] if latest_reports else None
        current_profile = mt_store.get_tenant_context_profile(identity.tenant_id)
        cur_p_ver = str(current_profile.get("updated_at") or "")
        cur_p_filled = bool(current_profile.get("is_filled"))
        rep_snap = (latest_report.get("profile_snapshot") or {}) if isinstance(latest_report, dict) else {}
        rep_p_ver = str(rep_snap.get("profile_updated_at") or "")
        rep_p_filled = bool(rep_snap.get("is_filled"))
        trend_report_stale = bool(
            latest_report is not None and (rep_p_ver != cur_p_ver or rep_p_filled != cur_p_filled)
        )
        # Never return a stale trend report as the active current judgment!
        effective_latest_report = None if trend_report_stale else latest_report
        live_trend_preview = (
            build_live_trend_preview(
                radar_detail=detail,
                items=items,
                profile=current_profile,
                window_hours=72,
                max_trends=4,
            )
            if (items and effective_latest_report is None)
            else None
        )
        recent_briefings = [
            build_public_briefing_dto(mt_store, b, include_markdown=False, tenant_id=identity.tenant_id)
            for b in mt_store.list_tenant_briefings(identity.tenant_id, radar_id, limit=5)
        ]
        return {
            "radar_id": radar_id,
            "radar_name": detail["name"],
            "items": items,
            "suggestions": mt_store.list_evolution_suggestions(identity.tenant_id, radar_id),
            "latest_trend_report": effective_latest_report,
            "live_trend_preview": live_trend_preview,
            "trend_report_stale": trend_report_stale,
            "briefing_schedules": mt_store.list_briefing_schedules(identity.tenant_id, radar_id),
            "recent_briefings": recent_briefings,
        }

    # ------------------------------------------------------------------
    # Platform-Universal Per-Radar Daily / Weekly Briefing Schedules & Reports
    # ------------------------------------------------------------------

    @app.get("/api/intel/radars/{radar_id}/briefing-schedule")
    async def get_briefing_schedule(radar_id: str, request: Request) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        detail = mt_store.get_radar_detail(identity.tenant_id, radar_id)
        if detail is None:
            raise HTTPException(status_code=404, detail="Radar not found")
        policy = _effective_quota(identity)
        existing = {s["kind"]: s for s in mt_store.list_briefing_schedules(identity.tenant_id, radar_id)}
        schedules = []
        for k, def_hr, def_wd in (("daily", 8, 6), ("weekly", 20, 6)):
            if k in existing:
                schedules.append(existing[k])
            else:
                schedules.append(
                    {
                        "radar_id": radar_id,
                        "kind": k,
                        "enabled": False,
                        "timezone": "Asia/Shanghai",
                        "calendar_rule": "calendar_day" if k == "daily" else "calendar_week",
                        "run_hour": def_hr,
                        "run_weekday": def_wd,
                        "use_llm": True,
                        "last_window_key": "",
                        "last_run_at": "",
                        "last_status": "",
                        "next_run_at": "",
                        "updated_at": "",
                    }
                )
        return {
            "radar_id": radar_id,
            "schedules": schedules,
            "max_active_briefing_schedules": int(policy.max_active_briefing_schedules),
        }

    @app.put("/api/intel/radars/{radar_id}/briefing-schedule")
    async def update_briefing_schedule(
        radar_id: str,
        req: BriefingScheduleUpdateRequest,
        request: Request,
    ) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        policy = _effective_quota(identity)
        _sync_entitlement(identity, policy)
        payloads: list[dict[str, Any]] = []
        for item in req.schedules:
            next_run = (
                compute_next_schedule_run_utc(
                    kind=item.kind,
                    timezone_name=item.timezone,
                    run_hour=item.run_hour,
                    run_weekday=item.run_weekday,
                )
                if item.enabled
                else ""
            )
            payloads.append(
                {
                    "kind": item.kind,
                    "enabled": item.enabled,
                    "timezone": item.timezone,
                    "run_hour": item.run_hour,
                    "run_weekday": item.run_weekday,
                    "use_llm": item.use_llm,
                    "next_run_at": next_run,
                }
            )
        try:
            saved = mt_store.upsert_briefing_schedules(
                identity.tenant_id,
                radar_id,
                payloads,
                max_active_schedules=int(policy.max_active_briefing_schedules),
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="Radar not found") from exc
        except QuotaExceededError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "status": "saved",
            "radar_id": radar_id,
            "schedules": saved,
            "max_active_briefing_schedules": int(policy.max_active_briefing_schedules),
        }

    @app.post("/api/intel/radars/{radar_id}/briefings/generate")
    async def generate_briefing(
        radar_id: str,
        req: BriefingGenerateRequest,
        request: Request,
    ) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        policy = _effective_quota(identity)
        _sync_entitlement(identity, policy)

        eff_use_llm = True if req.use_llm is None else bool(req.use_llm)
        llm_runtime = _resolve_tenant_llm_runtime(identity.tenant_id) if eff_use_llm else None
        try:
            res = await generate_radar_briefing_async(
                store=mt_store,
                tenant_id=identity.tenant_id,
                radar_id=radar_id,
                kind=req.kind,
                trigger_source="manual",
                timezone_name=req.timezone,
                use_llm=eff_use_llm,
                llm_runtime=llm_runtime,
                window_mode=req.window_mode,
                request_idempotency_key=req.idempotency_key,
                max_evidence=int(policy.max_briefing_evidence),
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="Radar not found") from exc
        except QuotaExceededError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        except (BriefingBusyError, BriefingUsageUnknownError) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        return {
            "briefing": build_public_briefing_dto(mt_store, res["briefing"], include_markdown=True, tenant_id=identity.tenant_id),
            "replayed": bool(res.get("replayed")),
            "job_status": str(res.get("job_status") or "succeeded"),
            "daily_briefing_budget": mt_store.get_daily_budget(identity.tenant_id),
        }

    @app.get("/api/intel/radars/{radar_id}/briefings")
    async def list_briefings(
        radar_id: str,
        request: Request,
        limit: int = Query(20, ge=1, le=50),
    ) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        detail = mt_store.get_radar_detail(identity.tenant_id, radar_id)
        if detail is None:
            raise HTTPException(status_code=404, detail="Radar not found")
        rows = mt_store.list_tenant_briefings(identity.tenant_id, radar_id, limit=limit)
        return {
            "radar_id": radar_id,
            "briefings": [build_public_briefing_dto(mt_store, b, include_markdown=False, tenant_id=identity.tenant_id) for b in rows],
            "daily_briefing_budget": mt_store.get_daily_budget(identity.tenant_id),
        }

    @app.get("/api/intel/radars/{radar_id}/briefings/{briefing_id}")
    async def get_briefing_detail(
        radar_id: str,
        briefing_id: str,
        request: Request,
    ) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        row = mt_store.get_tenant_briefing(identity.tenant_id, radar_id, briefing_id)
        if row is None:
            raise HTTPException(status_code=404, detail="Briefing not found")
        return {"briefing": build_public_briefing_dto(mt_store, row, include_markdown=True, tenant_id=identity.tenant_id)}

    @app.get("/api/intel/radars/{radar_id}/briefings/{briefing_id}/export")
    async def export_briefing(
        radar_id: str,
        briefing_id: str,
        request: Request,
        format: str = Query("md"),
    ) -> Response:
        identity = await require_aurelis_session(request, session_verifier)
        if (format or "md").strip().lower() != "md":
            raise HTTPException(status_code=400, detail="Only format=md export is supported")
        row = mt_store.get_tenant_briefing(identity.tenant_id, radar_id, briefing_id)
        if row is None:
            raise HTTPException(status_code=404, detail="Briefing not found")
        dto = build_public_briefing_dto(mt_store, row, include_markdown=True, for_export=True, tenant_id=identity.tenant_id)
        safe_id = "".join(ch for ch in briefing_id if ch.isalnum() or ch in {"-", "_"})[:40] or "report"
        return Response(
            content=dto["markdown"],
            media_type="text/markdown; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="argus-briefing-{safe_id}.md"',
                "Cache-Control": "private, no-store",
                "Vary": "Authorization",
            },
        )

    async def _authorize_internal_market_radar(
        radar_id: str,
        request: Request,
    ) -> tuple[AurelisSessionIdentity, dict[str, Any]]:
        identity = await require_aurelis_session(request, session_verifier)
        detail = mt_store.get_radar_detail(identity.tenant_id, radar_id)
        if detail is None:
            raise HTTPException(status_code=404, detail="Radar not found")
        if detail["status"] != "active":
            raise HTTPException(status_code=409, detail="Radar must be active before generating market report")

        # Real server-side internal-research access & license gate:
        # Only admin, explicitly allowlisted tenants, or sessions genuinely issued by /api/intel/dev/login
        # (never real fallback tenants even when enable_dev_auth is True).
        is_dev_issued = bool(dev_verifier is not None and dev_verifier.is_dev_issued(identity))
        is_authorized_tenant = (
            identity.plan_tier == "admin"
            or identity.tenant_id in market_brief_allowlist
            or is_dev_issued
        )
        if not is_authorized_tenant or not CN_FUTURES_MARKET_LICENSE_POLICY.allows("display"):
            raise HTTPException(
                status_code=403,
                detail="Internal CN futures market report is restricted to allowlisted internal research teams",
            )
        if detail.get("starter_pack_id") != "commodities-fundamentals":
            raise HTTPException(
                status_code=403,
                detail="CN futures market report requires an active commodities-fundamentals radar",
            )
        return identity, detail

    async def _run_budgeted_market_report(
        identity: AurelisSessionIdentity,
        coro_factory,
    ) -> dict[str, Any]:
        policy = _effective_quota(identity)
        _sync_entitlement(identity, policy)
        today_utc = datetime.now(timezone.utc).date().isoformat()
        try:
            mt_store.reserve_daily_budget(
                identity.tenant_id,
                budget_date=today_utc,
                max_briefings=max(1, int(policy.daily_briefing_limit)),
                max_cost_usd=float(policy.daily_cost_cap_usd),
                estimated_usd=0.0,
                count_briefing=True,
            )
        except QuotaExceededError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc

        budget_committed = False
        try:
            try:
                result = await coro_factory()
            except Exception as exc:
                raise HTTPException(status_code=503, detail="Upstream market data temporarily unavailable") from exc

            if int((result.get("ranked") or {}).get("total_monitored") or 0) == 0:
                raise HTTPException(
                    status_code=503,
                    detail="All upstream market quotes failed or expired; briefing budget refunded",
                )
            # Assemble final response payload (including budget snapshot) BEFORE committing budget
            result["daily_briefing_budget"] = mt_store.get_daily_budget(identity.tenant_id, today_utc)
            budget_committed = True
        finally:
            if not budget_committed:
                mt_store.settle_daily_budget(
                    identity.tenant_id,
                    budget_date=today_utc,
                    estimated_usd=0.0,
                    outcome="released",
                    release_briefing_count=True,
                )

        return result

    @app.post("/api/intel/radars/{radar_id}/market-brief")
    async def generate_market_brief(
        radar_id: str,
        req: MarketBriefRequest,
        request: Request,
    ) -> dict[str, Any]:
        """Generate a live structured MA-trend + trading-heat WeChat daily brief (internal-research gated)."""
        identity, _detail = await _authorize_internal_market_radar(radar_id, request)
        try:
            validated_symbols = validate_and_normalize_symbols(req.symbols, max_count=20)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        return await _run_budgeted_market_report(
            identity,
            lambda: generate_cn_futures_wechat_brief_async(
                symbols=validated_symbols,
                ma_window=req.ma_window,
                top_n=req.top_n,
                include_fundamentals=req.include_fundamentals,
            ),
        )

    @app.post("/api/intel/radars/{radar_id}/strength-ranking")
    async def generate_strength_ranking(
        radar_id: str,
        req: StrengthRankingRequest,
        request: Request,
    ) -> dict[str, Any]:
        """Generate daily domestic futures multi-horizon (short/medium/long) variety & sector strength ranking."""
        identity, _detail = await _authorize_internal_market_radar(radar_id, request)
        validated_custom_symbols: list[str] | None = None
        if req.scope == "custom":
            try:
                validated_custom_symbols = validate_and_normalize_symbols(
                    req.symbols, max_count=len(CN_FUTURES_CATALOG)
                )
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

        return await _run_budgeted_market_report(
            identity,
            lambda: generate_cn_futures_strength_ranking_async(
                scope=req.scope,
                symbols=validated_custom_symbols,
                top_n_per_direction=req.top_n_per_direction,
                short_weight=req.short_weight,
                medium_weight=req.medium_weight,
                long_weight=req.long_weight,
                include_watchlist_14_highlight=req.include_watchlist_14_highlight,
            ),
        )

    @app.get("/api/intel/radars/{radar_id}/trends")
    async def list_radar_trends(
        radar_id: str,
        request: Request,
        limit: int = Query(5, ge=1, le=10),
    ) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        detail = mt_store.get_radar_detail(identity.tenant_id, radar_id)
        if detail is None:
            raise HTTPException(status_code=404, detail="Radar not found")
        return {"reports": mt_store.list_tenant_trend_reports(identity.tenant_id, radar_id, limit=limit)}

    @app.post("/api/intel/radars/{radar_id}/trends/synthesize")
    async def synthesize_radar_trends(
        radar_id: str,
        req: TrendSynthesisRequest,
        request: Request,
    ) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        detail = mt_store.get_radar_detail(identity.tenant_id, radar_id)
        if detail is None:
            raise HTTPException(status_code=404, detail="Radar not found")
        if detail["status"] != "active":
            raise HTTPException(status_code=409, detail="Radar must be active before synthesizing trends")

        policy = _effective_quota(identity)
        try:
            mt_store.reserve_quota(
                identity.tenant_id,
                operation="trend_synthesize",
                daily_limit=policy.daily_trend_limit,
                units=1,
            )
        except QuotaExceededError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc

        llm_runtime = _resolve_tenant_llm_runtime(identity.tenant_id) if req.use_llm else None
        try:
            report = await synthesize_personalized_trends_async(
                store=mt_store,
                tenant_id=identity.tenant_id,
                radar_id=radar_id,
                window_hours=req.window_hours,
                max_trends=req.max_trends,
                use_llm=req.use_llm,
                llm_runtime=llm_runtime,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="Radar not found") from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {"report": report}

    @app.post("/api/intel/radars/{radar_id}/items/{item_id}/feedback")
    async def submit_feedback(
        radar_id: str,
        item_id: str,
        req: TenantFeedbackRequest,
        request: Request,
    ) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        try:
            result = process_tenant_feedback(
                mt_store,
                identity.tenant_id,
                radar_id,
                item_id,
                label=req.label,
                note=req.note,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="Radar item not found") from exc
        return result

    @app.post("/api/intel/radars/{radar_id}/suggestions/{suggestion_id}")
    async def act_on_suggestion(
        radar_id: str,
        suggestion_id: str,
        req: EvolutionSuggestionAction,
        request: Request,
    ) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        try:
            updated = mt_store.act_on_evolution_suggestion(
                identity.tenant_id,
                radar_id,
                suggestion_id,
                action=req.action,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="Suggestion not found") from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        score_global_items_for_radar(mt_store, identity.tenant_id, radar_id)
        return {"suggestion": updated}

    eff_market_policies = dict(market_provider_policies or {})
    eff_market_provider = market_provider or load_market_provider_from_env()
    eff_market_policies.setdefault(eff_market_provider.provider_id, eff_market_provider.license_policy)

    register_phase2c_market_routes(
        app,
        mt_store=mt_store,
        session_verifier=session_verifier,
        key_cipher=key_cipher,
        market_provider=eff_market_provider,
        provider_policies=eff_market_policies,
        email_adapter=market_email_adapter,
        wxpusher_adapter=market_wxpusher_adapter,
        feishu_adapter=market_feishu_adapter,
        allowed_internal_tenants=market_brief_allowlist,
        is_dev_issued_fn=(dev_verifier.is_dev_issued if dev_verifier is not None else None),
        server_secret=key_enc_secret,
    )

    return app


def create_mt_app(
    *,
    store: MultiTenantStore | None = None,
    verifier: SessionVerifier | None = None,
    database_url: str | None = None,
    seed_samples: bool = True,
    key_enc_secret: str | None = None,
    managed_aurelis_api_key: str | None = None,
    llm_transport: httpx.AsyncBaseTransport | None = None,
    dev_local_auth: bool | None = None,
    allowed_market_brief_tenants: set[str] | list[str] | None = None,
    market_provider: MarketDataProvider | None = None,
    market_provider_policies: dict[str, CommercialLicensePolicy] | None = None,
    market_email_adapter: EmailDeliveryAdapter | None = None,
    market_wxpusher_adapter: WxPusherDeliveryAdapter | None = None,
    market_feishu_adapter: FeishuDeliveryAdapter | None = None,
) -> FastAPI:
    app = FastAPI(
        title="ARGUS Multi-Tenant Intelligence (AURELIS Route B)",
        version="2.0.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    return register_mt_routes(
        app,
        store=store,
        verifier=verifier,
        database_url=database_url,
        seed_samples=seed_samples,
        key_enc_secret=key_enc_secret,
        managed_aurelis_api_key=managed_aurelis_api_key,
        llm_transport=llm_transport,
        dev_local_auth=dev_local_auth,
        allowed_market_brief_tenants=allowed_market_brief_tenants,
        market_provider=market_provider,
        market_provider_policies=market_provider_policies,
        market_email_adapter=market_email_adapter,
        market_wxpusher_adapter=market_wxpusher_adapter,
        market_feishu_adapter=market_feishu_adapter,
        mount_static=True,
        add_healthz=True,
    )
