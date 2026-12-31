"""Strict Pydantic v2 models for ARGUS Route B × AURELIS Multi-Tenant Radar."""

from __future__ import annotations

import math
import re
from typing import Any, Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ..models import utc_now

PerspectiveKind = Literal["research", "engineering", "business", "investor", "trader"]
SignalThresholdKind = Literal["breakthrough", "balanced", "comprehensive"]
LanguagePrefKind = Literal["global_zh", "en_only", "zh_only"]
RadarStatusKind = Literal["draft", "active", "archived"]
SourceScopeKind = Literal["shared_catalog", "tenant_private"]
VerificationStatusKind = Literal["verified", "verifying", "insufficient_coverage", "rejected"]
SuggestionKind = Literal["add_topic", "mute_source", "retire_source", "add_source"]
SuggestionStatusKind = Literal["pending", "applied", "dismissed", "reverted"]
LLMGatewayModeKind = Literal["aurelis_managed", "aurelis_user_key", "custom_byok"]
BriefingKind = Literal["daily", "weekly"]
BriefingStatusKind = Literal["ready", "empty_window", "ingest_degraded", "scoring_pending", "license_filtered"]
BriefingJobStatusKind = Literal[
    "pending", "claimed", "generating", "succeeded",
    "empty_window", "retryable_failed", "terminal_failed", "usage_unknown",
]
LicenseStageKind = Literal["ingest", "store_full_text", "pre_llm_dispatch", "pre_commit", "display", "export"]


class LicensePolicy(BaseModel):
    """Default-deny 5-dimension license policy enforced at ingest, LLM, display, and export gates."""

    license_class: str = Field(default="denied", max_length=40)
    allow_ingest: bool = False
    allow_store_full_text: bool = False
    allow_llm_process: bool = False
    allow_display_in_app: bool = False
    allow_export: bool = False
    reviewed_at: str = Field(default="", max_length=40)
    terms_url: str = Field(default="", max_length=300)

    @model_validator(mode="after")
    def _enforce_dependencies(self) -> "LicensePolicy":
        if not self.allow_ingest:
            if any((self.allow_store_full_text, self.allow_llm_process, self.allow_display_in_app, self.allow_export)):
                raise ValueError("allow_ingest must be True before downstream license permissions can be enabled")
        if self.allow_export and not self.allow_display_in_app:
            raise ValueError("allow_export requires allow_display_in_app=True")
        return self

    def allows(self, stage: LicenseStageKind) -> bool:
        if stage == "ingest":
            return bool(self.allow_ingest)
        if stage == "store_full_text":
            return bool(self.allow_ingest and self.allow_store_full_text)
        if stage == "pre_llm_dispatch":
            return bool(self.allow_ingest and self.allow_llm_process)
        if stage == "pre_commit":
            return bool(self.allow_ingest and self.allow_display_in_app)
        if stage == "display":
            return bool(self.allow_ingest and self.allow_display_in_app)
        if stage == "export":
            return bool(self.allow_ingest and self.allow_display_in_app and self.allow_export)
        return False


def validate_iana_timezone(tz_name: str) -> str:
    cleaned = (tz_name or "").strip()
    if not cleaned or len(cleaned) > 64:
        raise ValueError("Timezone must be a valid IANA identifier (e.g. Asia/Shanghai)")
    try:
        ZoneInfo(cleaned)
    except (ZoneInfoNotFoundError, KeyError, ValueError) as exc:
        raise ValueError(f"Unsupported IANA timezone: {cleaned!r}") from exc
    return cleaned


def _clean_list(values: Any, *, max_items: int = 20, max_len: int = 80) -> list[str]:
    if values is None:
        return []
    if isinstance(values, str):
        raw = re.split(r"[,，;；\n]+", values)
    elif isinstance(values, list):
        raw = [str(v) for v in values]
    else:
        raise ValueError("Expected list of strings")
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        s = item.strip()[:max_len]
        if s and s.lower() not in seen:
            seen.add(s.lower())
            out.append(s)
    return out[:max_items]


class AurelisSessionIdentity(BaseModel):
    """Authoritative browser session identity returned by AURELIS internal introspection."""

    user_id: int = Field(..., gt=0)
    tenant_id: str = Field(..., min_length=3, max_length=80)
    username: str = Field(..., min_length=1, max_length=80)
    display_name: str = Field(default="", max_length=120)
    role: int = Field(default=1)
    group: str = Field(default="default", max_length=64)
    plan_tier: Literal["standard", "pro", "admin"] = "standard"
    session_id: str = Field(..., min_length=1, max_length=128)
    credential_kind: Literal["session"] = "session"


class TenantQuotaPolicy(BaseModel):
    """Per-tier resource & cost guardrails.

    Note: Platform background guardrails (`max_active_briefing_schedules`,
    `daily_briefing_limit`, `daily_cost_cap_usd`, `max_briefing_evidence`) remain
    independently enforced even when a tenant supplies a BYOK LLM key.
    """

    max_active_radars: int
    daily_draft_limit: int
    daily_hunter_queries: int
    daily_llm_test_limit: int = 30
    daily_trend_limit: int = 20
    max_private_sources_per_radar: int
    max_shared_sources_per_radar: int
    draft_ttl_hours: int = 24
    unlimited_by_own_gateway: bool = False
    max_active_briefing_schedules: int = 6
    daily_briefing_limit: int = 6
    daily_cost_cap_usd: float = 1.5
    max_briefing_evidence: int = 30
    briefing_retention_days: int = 90


PLAN_QUOTAS: dict[str, TenantQuotaPolicy] = {
    "standard": TenantQuotaPolicy(
        max_active_radars=10,
        daily_draft_limit=30,
        daily_hunter_queries=60,
        daily_llm_test_limit=30,
        daily_trend_limit=20,
        max_private_sources_per_radar=20,
        max_shared_sources_per_radar=60,
        draft_ttl_hours=24,
        max_active_briefing_schedules=6,
        daily_briefing_limit=6,
        daily_cost_cap_usd=1.5,
        max_briefing_evidence=30,
        briefing_retention_days=90,
    ),
    "pro": TenantQuotaPolicy(
        max_active_radars=30,
        daily_draft_limit=100,
        daily_hunter_queries=200,
        daily_llm_test_limit=100,
        daily_trend_limit=60,
        max_private_sources_per_radar=50,
        max_shared_sources_per_radar=100,
        draft_ttl_hours=48,
        max_active_briefing_schedules=20,
        daily_briefing_limit=24,
        daily_cost_cap_usd=8.0,
        max_briefing_evidence=40,
        briefing_retention_days=365,
    ),
    "admin": TenantQuotaPolicy(
        max_active_radars=0,
        daily_draft_limit=0,
        daily_hunter_queries=0,
        daily_llm_test_limit=0,
        daily_trend_limit=0,
        max_private_sources_per_radar=0,
        max_shared_sources_per_radar=0,
        draft_ttl_hours=72,
        max_active_briefing_schedules=50,
        daily_briefing_limit=100,
        daily_cost_cap_usd=50.0,
        max_briefing_evidence=50,
        briefing_retention_days=0,
    ),
}


def quota_for_plan(
    plan_tier: str,
    *,
    llm_mode: str = "aurelis_managed",
    has_own_key: bool = False,
    unlimited_override: bool = False,
) -> TenantQuotaPolicy:
    """Resolve effective tenant quota.

    - `0` means unlimited for interactive draft/test/trend counters.
    - Admin tier or explicit `unlimited_override` removes interactive caps while
      retaining finite background schedule/briefing guardrails to protect shared infrastructure.
    - BYOK unlocks unlimited interactive draft/test/trend calls, while background briefing
      schedules, daily briefing generations, and daily cost ceilings stay bounded.
    """
    tier_key = (plan_tier or "").strip().lower()
    base = PLAN_QUOTAS.get(tier_key, PLAN_QUOTAS["standard"])
    if unlimited_override or tier_key == "admin":
        admin_q = PLAN_QUOTAS["admin"]
        return TenantQuotaPolicy(
            max_active_radars=0,
            daily_draft_limit=0,
            daily_hunter_queries=0,
            daily_llm_test_limit=0,
            daily_trend_limit=0,
            max_private_sources_per_radar=0,
            max_shared_sources_per_radar=0,
            draft_ttl_hours=72,
            unlimited_by_own_gateway=bool(has_own_key),
            max_active_briefing_schedules=admin_q.max_active_briefing_schedules,
            daily_briefing_limit=admin_q.daily_briefing_limit,
            daily_cost_cap_usd=admin_q.daily_cost_cap_usd,
            max_briefing_evidence=admin_q.max_briefing_evidence,
            briefing_retention_days=admin_q.briefing_retention_days,
        )
    if has_own_key and llm_mode in {"aurelis_user_key", "custom_byok"}:
        return base.model_copy(
            update={
                "max_active_radars": max(base.max_active_radars, 20 if tier_key == "standard" else 50),
                "daily_draft_limit": 0,
                "daily_hunter_queries": 0,
                "daily_llm_test_limit": 0,
                "daily_trend_limit": 0,
                "max_private_sources_per_radar": max(base.max_private_sources_per_radar, 50),
                "unlimited_by_own_gateway": True,
                # Keep platform background briefing schedules & generation caps bounded even under BYOK!
                "max_active_briefing_schedules": base.max_active_briefing_schedules,
                "daily_briefing_limit": base.daily_briefing_limit,
                "daily_cost_cap_usd": max(base.daily_cost_cap_usd, 10.0 if tier_key == "standard" else 25.0),
            }
        )
    return base


class OnboardingDraftRequest(BaseModel):
    """User input from the 30-second Auto-Radar onboarding wizard."""

    radar_name: str = Field(default="", max_length=80)
    intent_text: str = Field(default="", max_length=600)
    starter_pack_id: str = Field(default="", max_length=64)
    perspective: PerspectiveKind = "engineering"
    signal_threshold: SignalThresholdKind = "breakthrough"
    language_pref: LanguagePrefKind = "global_zh"
    selected_facets: dict[str, list[str]] = Field(default_factory=dict)
    anti_noise: list[str] = Field(default_factory=list)
    custom_urls: list[str] = Field(default_factory=list)
    run_live_trial: bool = False
    idempotency_key: str = Field(default="", max_length=120)

    @field_validator("selected_facets", mode="before")
    @classmethod
    def _clean_selected_facets(cls, v: Any) -> dict[str, list[str]]:
        if v is None:
            return {}
        if not isinstance(v, dict):
            raise ValueError("selected_facets must be an object mapping facet_id -> option_id[]")
        out: dict[str, list[str]] = {}
        for raw_k, raw_vals in list(v.items())[:12]:
            k = str(raw_k or "").strip()[:64]
            if not k:
                continue
            vals = _clean_list(raw_vals, max_items=16, max_len=64)
            if vals:
                out[k] = vals
        return out

    @field_validator("anti_noise", mode="before")
    @classmethod
    def _clean_anti_noise(cls, v: Any) -> list[str]:
        return _clean_list(v, max_items=16, max_len=60)

    @field_validator("custom_urls", mode="before")
    @classmethod
    def _clean_urls(cls, v: Any) -> list[str]:
        return _clean_list(v, max_items=60, max_len=500)


class RadarTopicSpec(BaseModel):
    topic_id: str = Field(..., min_length=1, max_length=64)
    name: str = Field(..., min_length=1, max_length=80)
    keywords: list[str] = Field(..., min_length=1, max_length=20)
    weight: float = Field(default=1.3, ge=0.2, le=3.0)
    enabled: bool = True

    @field_validator("keywords", mode="before")
    @classmethod
    def _clean_kws(cls, v: Any) -> list[str]:
        return _clean_list(v, max_items=20, max_len=60)


class RadarLensSpec(BaseModel):
    lens_id: str = Field(..., min_length=1, max_length=64)
    name: str = Field(..., min_length=1, max_length=60)
    description: str = Field(default="", max_length=200)
    tiers: list[str] = Field(default_factory=list)
    include_keywords: list[str] = Field(default_factory=list)
    min_score: float = Field(default=0.0, ge=0.0, le=10.0)


class RadarBlueprint(BaseModel):
    """Structured blueprint compiled from user intent. Never contains LLM-hallucinated URLs."""

    radar_name: str = Field(..., min_length=1, max_length=80)
    domain_pack: str = Field(default="custom", max_length=64)
    domain_pack_version: str = Field(default="1.0", max_length=32)
    selected_facets: dict[str, list[str]] = Field(default_factory=dict)
    report_template_id: str = Field(default="general_intel_brief", max_length=64)
    honest_scope_notice_zh: str = Field(default="", max_length=400)
    summary_zh: str = Field(default="", max_length=320)
    topics: list[RadarTopicSpec] = Field(..., min_length=1, max_length=12)
    muted_keywords: list[str] = Field(default_factory=list, max_length=30)
    catalog_source_ids: list[str] = Field(default_factory=list, max_length=40)
    hunter_queries: list[tuple[str, str]] = Field(default_factory=list, max_length=12)
    starter_lenses: list[RadarLensSpec] = Field(default_factory=list, max_length=6)
    coverage_assessment: Literal["strong", "moderate", "insufficient"] = "strong"
    coverage_note: str = Field(default="", max_length=300)


class SourceTrialSample(BaseModel):
    title: str
    url: str
    published_at: str = ""
    matched_topics: list[str] = Field(default_factory=list)
    relevance_score: float = 0.0
    reason: str = ""


class SourceVerificationResult(BaseModel):
    """Four-gate source quality evaluation: SSRF reachability, freshness, relevance, duplication."""

    binding_id: str
    scope: SourceScopeKind
    catalog_id: str = ""
    catalog_trusted: bool = False
    live_verified: bool = False
    kind: str
    name: str
    url: str = ""
    repo: str = ""
    ssrf_ok: bool = True
    freshness_ok: bool = False
    relevance_score: float = 0.0
    relevance_ok: bool = False
    duplication_rate: float = 0.0
    duplication_ok: bool = True
    status: VerificationStatusKind = "verifying"
    note: str = ""
    sample_items: list[SourceTrialSample] = Field(default_factory=list)


class RadarActivateRequest(BaseModel):
    """Optional user edits applied right before idempotently activating a draft radar."""

    radar_name: str | None = Field(default=None, max_length=80)
    topics: list[RadarTopicSpec] | None = None
    muted_keywords: list[str] | None = None
    selected_binding_ids: list[str] | None = None
    idempotency_key: str = Field(default="", max_length=120)


class TenantFeedbackRequest(BaseModel):
    label: Literal["saved", "relevant", "deep_research", "not_interested", "irrelevant", "ignored", "dismissed"]
    note: str = Field(default="", max_length=240)


class EvolutionSuggestionAction(BaseModel):
    action: Literal["apply", "dismiss", "revert"]


class EvolutionSuggestion(BaseModel):
    suggestion_id: str
    radar_id: str
    kind: SuggestionKind
    title: str
    reason: str
    payload: dict[str, Any] = Field(default_factory=dict)
    status: SuggestionStatusKind = "pending"
    created_at: str = Field(default_factory=utc_now)


class TenantLLMConfigRequest(BaseModel):
    """Per-tenant LLM gateway configuration: AURELIS official or BYOK custom OpenAI-compatible gateway."""

    mode: LLMGatewayModeKind = "aurelis_managed"
    base_url: str = Field(default="", max_length=300)
    model: str = Field(default="", max_length=120)
    api_key: str | None = Field(default=None, max_length=512)
    clear_api_key: bool = False
    confirm_clear_saved_key: bool = False
    expected_updated_at: str | None = Field(default=None, max_length=64)


class TenantLLMTestRequest(BaseModel):
    """Optional override payload to test a gateway before saving, or test currently saved config."""

    mode: LLMGatewayModeKind | None = None
    base_url: str | None = Field(default=None, max_length=300)
    model: str | None = Field(default=None, max_length=120)
    api_key: str | None = Field(default=None, max_length=512)


class TenantContextProfileRequest(BaseModel):
    """Self-filled user context profile: who they are, what they are building, what they care about."""

    role_title: str = Field(default="", max_length=120)
    current_projects: str = Field(default="", max_length=1200)
    current_goals: str = Field(default="", max_length=1200)
    focus_entities: list[str] = Field(default_factory=list)
    constraints_or_risks: str = Field(default="", max_length=800)

    @field_validator("focus_entities", mode="before")
    @classmethod
    def _clean_focus_entities(cls, v: Any) -> list[str]:
        return _clean_list(v, max_items=30, max_len=60)


class TrendSynthesisRequest(BaseModel):
    window_hours: int = Field(default=72, ge=6, le=720)
    max_trends: int = Field(default=4, ge=1, le=8)
    use_llm: bool = True


class TrendEvidenceItem(BaseModel):
    item_id: str
    title: str
    url: str
    source_name: str
    score: float = 0.0
    published_at: str = ""


class PersonalizedTrendCard(BaseModel):
    trend_id: str
    trend_title: str
    momentum: Literal["breakthrough", "rising", "watch"] = "rising"
    signal_count: int = 1
    trend_summary: str
    relevance_to_you: str
    action_items: list[str] = Field(default_factory=list)
    matched_profile_hooks: list[str] = Field(default_factory=list)
    evidence_items: list[TrendEvidenceItem] = Field(default_factory=list)


class BriefingScheduleItemRequest(BaseModel):
    """Platform-universal per-radar briefing schedule config (independent of domain pack)."""

    kind: BriefingKind
    enabled: bool = False
    timezone: str = Field(default="Asia/Shanghai", max_length=64)
    run_hour: int = Field(default=8, ge=0, le=23)
    run_weekday: int = Field(default=6, ge=0, le=6)
    use_llm: bool = True

    @field_validator("timezone")
    @classmethod
    def _validate_tz(cls, v: str) -> str:
        return validate_iana_timezone(v)


class BriefingScheduleUpdateRequest(BaseModel):
    schedules: list[BriefingScheduleItemRequest] = Field(..., min_length=1, max_length=2)

    @model_validator(mode="after")
    def _unique_kinds(self) -> "BriefingScheduleUpdateRequest":
        kinds = [s.kind for s in self.schedules]
        if len(kinds) != len(set(kinds)):
            raise ValueError("Duplicate schedule kind in update payload")
        return self


class BriefingGenerateRequest(BaseModel):
    kind: BriefingKind = "daily"
    timezone: str = Field(default="", max_length=64)
    use_llm: bool | None = None
    idempotency_key: str = Field(default="", max_length=120)
    window_mode: Literal["latest_complete", "current_partial"] = "latest_complete"

    @field_validator("timezone")
    @classmethod
    def _validate_optional_tz(cls, v: str) -> str:
        cleaned = (v or "").strip()
        if not cleaned:
            return ""
        return validate_iana_timezone(cleaned)


class MarketBriefRequest(BaseModel):
    """Self-service structured China futures MA-trend + trading-heat WeChat daily briefing request."""

    model_config = ConfigDict(extra="forbid")

    symbols: list[str] | None = Field(default=None)
    ma_window: int = Field(default=20, ge=5, le=40)
    top_n: int = Field(default=5, ge=1, le=10)
    include_fundamentals: bool = True

    @field_validator("symbols", mode="before")
    @classmethod
    def _clean_symbols(cls, v: Any) -> list[str] | None:
        if v is None:
            return None
        if not isinstance(v, list):
            raise ValueError("symbols must be a list of China futures symbols")
        if len(v) == 0:
            raise ValueError("symbols must not be empty when explicitly provided")
        if len(v) > 20:
            raise ValueError("symbols may contain at most 20 instruments")
        cleaned: list[str] = []
        seen: set[str] = set()
        for item in v:
            if not isinstance(item, str):
                raise ValueError("Each symbol must be a string")
            s = item.strip().upper()
            if not s or len(s) > 16:
                raise ValueError("Each symbol must be a non-empty string up to 16 characters")
            if s not in seen:
                seen.add(s)
                cleaned.append(s)
        return cleaned


MAX_CN_FUTURES_RANKING_SYMBOLS = 63


class StrengthRankingRequest(BaseModel):
    """Daily domestic China futures multi-horizon (short/medium/long) variety & sector strength ranking request."""

    model_config = ConfigDict(extra="forbid")

    scope: Literal["all_domestic", "watchlist_14", "custom"] = "all_domestic"
    symbols: list[str] | None = Field(default=None)
    top_n_per_direction: int = Field(default=10, ge=1, le=MAX_CN_FUTURES_RANKING_SYMBOLS)
    short_weight: float = Field(default=0.25, gt=0.0, le=1.0)
    medium_weight: float = Field(default=0.45, gt=0.0, le=1.0)
    long_weight: float = Field(default=0.30, gt=0.0, le=1.0)
    include_watchlist_14_highlight: bool = True

    @field_validator("short_weight", "medium_weight", "long_weight", mode="before")
    @classmethod
    def _strict_finite_weight(cls, v: Any) -> float:
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            raise ValueError("Horizon weight must be a finite numeric value (booleans not allowed)")
        fval = float(v)
        if not math.isfinite(fval):
            raise ValueError("Horizon weight must be finite")
        return fval

    @field_validator("symbols", mode="before")
    @classmethod
    def _clean_ranking_symbols(cls, v: Any) -> list[str] | None:
        if v is None:
            return None
        if not isinstance(v, list):
            raise ValueError("symbols must be a list of China futures symbols")
        if len(v) == 0:
            raise ValueError("symbols must not be empty when explicitly provided")
        if len(v) > MAX_CN_FUTURES_RANKING_SYMBOLS:
            raise ValueError(f"symbols may contain at most {MAX_CN_FUTURES_RANKING_SYMBOLS} instruments")
        cleaned: list[str] = []
        seen: set[str] = set()
        for item in v:
            if not isinstance(item, str):
                raise ValueError("Each symbol must be a string")
            s = item.strip().upper()
            if not s or len(s) > 16:
                raise ValueError("Each symbol must be a non-empty string up to 16 characters")
            if s not in seen:
                seen.add(s)
                cleaned.append(s)
        return cleaned

    @model_validator(mode="after")
    def _validate_scope_and_weights(self) -> "StrengthRankingRequest":
        if self.scope == "custom":
            if not self.symbols:
                raise ValueError("symbols is required when scope='custom'")
        elif self.symbols is not None:
            raise ValueError("symbols may only be specified when scope='custom'")
        return self


class MarketConfigUpdateRequest(BaseModel):
    """Per-radar persistent self-service configuration for automated domestic futures daily reports."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    scope: Literal["all_domestic", "watchlist_14", "custom"] = "all_domestic"
    custom_symbols: list[str] | None = Field(default=None)
    brief_symbols: list[str] | None = Field(default=None)
    ma_window: int = Field(default=20, ge=5, le=40)
    short_weight: float = Field(default=0.25, gt=0.0, le=1.0)
    medium_weight: float = Field(default=0.45, gt=0.0, le=1.0)
    long_weight: float = Field(default=0.30, gt=0.0, le=1.0)
    top_n_per_direction: int = Field(default=10, ge=1, le=MAX_CN_FUTURES_RANKING_SYMBOLS)
    include_brief_top_n: int = Field(default=5, ge=1, le=10)
    include_fundamentals: bool = False
    include_watchlist_14_highlight: bool = True
    timezone: str = Field(default="Asia/Shanghai", max_length=64)
    schedule_hour: int = Field(default=15, ge=0, le=23)
    schedule_minute: int = Field(default=30, ge=0, le=59)

    @field_validator("timezone")
    @classmethod
    def _validate_tz(cls, v: str) -> str:
        return validate_iana_timezone(v)

    @field_validator("short_weight", "medium_weight", "long_weight", mode="before")
    @classmethod
    def _strict_weight(cls, v: Any) -> float:
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            raise ValueError("Horizon weight must be a finite numeric value (booleans not allowed)")
        fval = float(v)
        if not math.isfinite(fval):
            raise ValueError("Horizon weight must be finite")
        return fval

    @field_validator("custom_symbols", mode="before")
    @classmethod
    def _clean_custom_symbols(cls, v: Any) -> list[str] | None:
        if v is None:
            return None
        if not isinstance(v, list) or len(v) == 0 or len(v) > MAX_CN_FUTURES_RANKING_SYMBOLS:
            raise ValueError(f"custom_symbols must be a list of 1..{MAX_CN_FUTURES_RANKING_SYMBOLS} symbols")
        out, seen = [], set()
        for item in v:
            if not isinstance(item, str) or not item.strip() or len(item.strip()) > 16:
                raise ValueError("Each symbol must be a non-empty string up to 16 chars")
            s = item.strip().upper()
            if s not in seen:
                seen.add(s)
                out.append(s)
        return out

    @field_validator("brief_symbols", mode="before")
    @classmethod
    def _clean_brief_symbols(cls, v: Any) -> list[str] | None:
        if v is None:
            return None
        if not isinstance(v, list) or len(v) == 0 or len(v) > 20:
            raise ValueError("brief_symbols must be a list of 1..20 symbols")
        out, seen = [], set()
        for item in v:
            if not isinstance(item, str) or not item.strip() or len(item.strip()) > 16:
                raise ValueError("Each symbol must be a non-empty string up to 16 chars")
            s = item.strip().upper()
            if s not in seen:
                seen.add(s)
                out.append(s)
        return out

    @model_validator(mode="after")
    def _validate_scope(self) -> "MarketConfigUpdateRequest":
        if self.scope == "custom" and not self.custom_symbols:
            raise ValueError("custom_symbols is required when scope='custom'")
        if self.scope != "custom" and self.custom_symbols is not None:
            raise ValueError("custom_symbols may only be specified when scope='custom'")
        return self


class MarketIntentParseRequest(BaseModel):
    """Natural-language request describing desired China futures varieties, sectors, horizon, and schedule."""

    model_config = ConfigDict(extra="forbid")

    intent_text: str = Field(..., min_length=2, max_length=800)


class DeliveryTargetCreateRequest(BaseModel):
    """Register or update a tenant delivery target (Feishu group bot, Email, or optional WxPusher UID)."""

    model_config = ConfigDict(extra="forbid")

    channel: Literal["email", "wxpusher", "feishu"]
    destination: str = Field(..., min_length=4, max_length=254)
    label: str = Field(default="", max_length=60)
    signing_secret: str = Field(default="", max_length=128)
    enabled: bool = True

    @model_validator(mode="after")
    def _validate_channel_secret(self) -> "DeliveryTargetCreateRequest":
        if self.signing_secret.strip() and self.channel != "feishu":
            raise ValueError("signing_secret is only supported for channel='feishu'")
        return self


class DeliveryTargetVerifyRequest(BaseModel):
    """Confirm a 6-digit verification code."""

    model_config = ConfigDict(extra="forbid")

    code: str = Field(..., min_length=6, max_length=6, pattern=r"^\d{6}$")


class DeliveryUnsubscribeRequest(BaseModel):
    """Record a permanent per-tenant channel suppression and cancel pending Outbox deliveries."""

    model_config = ConfigDict(extra="forbid")

    channel: Literal["email", "wxpusher", "feishu"]
    destination: str = Field(..., min_length=4, max_length=254)
    reason: str = Field(default="user_unsubscribed", max_length=120)


DeliveryRouteModeKind = Literal["all_verified", "selected_targets"]


class RadarDeliveryRoutesUpdateRequest(BaseModel):
    """Explicit per-radar delivery routing binding (prevents cross-group broadcast across sub-libraries)."""

    model_config = ConfigDict(extra="forbid")

    mode: DeliveryRouteModeKind = "selected_targets"
    target_ids: list[str] = Field(default_factory=list, max_length=50)

    @field_validator("target_ids", mode="before")
    @classmethod
    def _clean_target_ids(cls, v: Any) -> list[str]:
        if v is None:
            return []
        if not isinstance(v, list):
            raise ValueError("target_ids must be a list of strings")
        out: list[str] = []
        seen: set[str] = set()
        for item in v:
            if not isinstance(item, str) or not item.strip() or len(item.strip()) > 64:
                raise ValueError("Each target_id must be a non-empty string up to 64 chars")
            s = item.strip()
            if s not in seen:
                seen.add(s)
                out.append(s)
        return out


class CommoditiesSublibraryCreateRequest(BaseModel):
    """1-click creation of an independent logical sub-library (radar) under commodities-fundamentals."""

    model_config = ConfigDict(extra="forbid")

    preset_id: str = Field(default="", max_length=60)
    name: str = Field(default="", max_length=80)
    intent_text: str = Field(default="", max_length=800)
    custom_symbols: list[str] | None = Field(default=None)
    ma_window: int | None = Field(default=None, ge=5, le=40)
    enable_daily_schedule: bool | None = Field(default=True)
    delivery_route_mode: DeliveryRouteModeKind | None = Field(default=None)
    target_ids: list[str] | None = Field(default=None, max_length=50)

    @field_validator("custom_symbols", mode="before")
    @classmethod
    def _clean_sublib_symbols(cls, v: Any) -> list[str] | None:
        if v is None:
            return None
        if not isinstance(v, list) or len(v) == 0 or len(v) > MAX_CN_FUTURES_RANKING_SYMBOLS:
            raise ValueError(f"custom_symbols must be a list of 1..{MAX_CN_FUTURES_RANKING_SYMBOLS} symbols")
        out: list[str] = []
        seen: set[str] = set()
        for item in v:
            if not isinstance(item, str) or not item.strip() or len(item.strip()) > 16:
                raise ValueError("Each symbol must be a non-empty string up to 16 chars")
            s = item.strip().upper()
            if s not in seen:
                seen.add(s)
                out.append(s)
        return out

    @field_validator("target_ids", mode="before")
    @classmethod
    def _clean_sublib_targets(cls, v: Any) -> list[str] | None:
        if v is None:
            return None
        if not isinstance(v, list):
            raise ValueError("target_ids must be a list of strings")
        out: list[str] = []
        seen: set[str] = set()
        for item in v:
            if not isinstance(item, str) or not item.strip() or len(item.strip()) > 64:
                raise ValueError("Each target_id must be a non-empty string up to 64 chars")
            s = item.strip()
            if s not in seen:
                seen.add(s)
                out.append(s)
        return out

    @model_validator(mode="after")
    def _require_direction(self) -> "CommoditiesSublibraryCreateRequest":
        if not (self.preset_id.strip() or self.intent_text.strip() or self.custom_symbols):
            raise ValueError("At least one of preset_id, intent_text, or custom_symbols is required")
        return self


QuickDomainPackKind = Literal[
    "ai-frontier",
    "tech-markets",
    "embodied-robotics",
    "indie-saas",
    "commodities-fundamentals",
    "custom",
]


class QuickRadarCreateRequest(BaseModel):
    """1-click creation of a dedicated intelligence radar in ANY domain (AI, Tech/Chips, Robotics, SaaS, Commodities, Custom)."""

    model_config = ConfigDict(extra="forbid")

    starter_pack_id: QuickDomainPackKind = "ai-frontier"
    name: str = Field(default="", max_length=80)
    intent_text: str = Field(default="", max_length=800)
    perspective: PerspectiveKind | None = Field(default=None)
    enable_daily_briefing: bool = True
    daily_hour: int = Field(default=8, ge=0, le=23)
    enable_weekly_briefing: bool = False
    timezone: str = Field(default="Asia/Shanghai", max_length=64)
    delivery_route_mode: DeliveryRouteModeKind | None = Field(default=None)
    target_ids: list[str] | None = Field(default=None, max_length=50)

    @field_validator("timezone")
    @classmethod
    def _validate_quick_tz(cls, v: str) -> str:
        return validate_iana_timezone(v)

    @field_validator("target_ids", mode="before")
    @classmethod
    def _clean_quick_targets(cls, v: Any) -> list[str] | None:
        if v is None:
            return None
        if not isinstance(v, list):
            raise ValueError("target_ids must be a list of strings")
        out: list[str] = []
        seen: set[str] = set()
        for item in v:
            if not isinstance(item, str) or not item.strip() or len(item.strip()) > 64:
                raise ValueError("Each target_id must be a non-empty string up to 64 chars")
            s = item.strip()
            if s not in seen:
                seen.add(s)
                out.append(s)
        return out

    @model_validator(mode="after")
    def _require_custom_intent(self) -> "QuickRadarCreateRequest":
        if self.starter_pack_id == "custom" and len(self.intent_text.strip()) < 2:
            raise ValueError("intent_text (>=2 chars) is required when starter_pack_id='custom'")
        return self


