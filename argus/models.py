"""Strict Pydantic v2 domain models for ARGUS."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


from .i18n import normalize_language


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def stable_item_id(source: str, url: str, title: str) -> str:
    identity = f"{source.strip().lower()}|{url.strip()}|{title.strip()}".encode("utf-8", "ignore")
    return hashlib.sha256(identity).hexdigest()


def normalize_text(value: str, limit: int = 100_000) -> str:
    # str.split() collapses the same Unicode whitespace as r"\s+" and is much faster;
    # this runs on the full body of every item loaded from SQLite.
    return " ".join((value or "").split())[:limit]


class PriorityTier(str, Enum):
    P0 = "P0"
    P1 = "P1"
    P2 = "P2"


class TimelinessLevel(str, Enum):
    BREAKING = "breaking"
    RECENT = "recent"
    EVERGREEN = "evergreen"
    STALE = "stale"


class FeedbackLabel(str, Enum):
    SAVED = "saved"
    IGNORED = "ignored"
    NOT_INTERESTED = "not_interested"
    DEEP_RESEARCH = "deep_research"
    RELEVANT = "relevant"
    IRRELEVANT = "irrelevant"
    DISMISSED = "dismissed"


class FactClaim(BaseModel):
    statement: str = Field(..., min_length=2, max_length=600)
    source_ids: list[str] = Field(..., min_length=1, max_length=6)
    quote_or_detail: str = Field(default="", max_length=400)


class IntelligenceAnalysis(BaseModel):
    """Strict Stage-1 tool-free structured intelligence output contract (zero silent truncation/coercion)."""

    chinese_title: str = Field(..., min_length=2, max_length=160)
    summary_zh: str = Field(..., min_length=10, max_length=2000)
    english_title: str = Field(default="", max_length=200)
    summary_en: str = Field(default="", max_length=2000)
    output_language: str = Field(default="zh-CN", max_length=16)
    facts: list[FactClaim] = Field(..., min_length=1, max_length=15)
    inferences: list[str] = Field(default_factory=list, max_length=10)
    rumors: list[str] = Field(default_factory=list, max_length=10)
    model_judgment: str = Field(..., min_length=8, max_length=1600)
    why_it_matters: str = Field(..., min_length=5, max_length=1000)
    action_items: list[str] = Field(default_factory=list, max_length=10)
    timeliness: TimelinessLevel = TimelinessLevel.RECENT
    source_credibility: float = Field(..., ge=0.0, le=1.0)
    user_value_score: float = Field(..., ge=0.0, le=10.0)
    priority_tier: PriorityTier = PriorityTier.P2
    topic_tags: list[str] = Field(default_factory=list, max_length=12)
    event_key: str = Field(default="", max_length=120)
    analysis_mode: str = Field(default="llm", max_length=32)
    evidence_sources: dict[str, dict[str, str]] = Field(default_factory=dict)

    @field_validator("source_credibility", "user_value_score", mode="before")
    @classmethod
    def _reject_non_numeric_scores(cls, v: Any) -> Any:
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            raise ValueError("Score/credibility must be a strict numeric value, not bool/string")
        return float(v)

    @field_validator("inferences", "rumors", "action_items", "topic_tags", mode="before")
    @classmethod
    def _validate_strict_str_list(cls, v: Any) -> list[str]:
        if not isinstance(v, list):
            raise ValueError("Field must be a JSON array of strings")
        out: list[str] = []
        for elem in v:
            if not isinstance(elem, str):
                raise ValueError("Array elements must be strings")
            s = elem.strip()
            if s:
                if len(s) > 400:
                    raise ValueError("String item exceeds 400 chars")
                out.append(s)
        return out


class Item(BaseModel):
    """Normalized intelligence item preserving full source provenance."""

    source: str
    source_type: str = "rss"
    title: str
    url: str
    content: str = ""
    published_at: str = ""
    collected_at: str = Field(default_factory=utc_now)
    tags: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    item_id: str = ""
    score: float = 0.0
    priority_tier: str = "P2"
    cluster_id: str = ""
    summary: str = ""
    analysis: dict[str, Any] = Field(default_factory=dict)

    def model_post_init(self, __context: Any) -> None:
        self.title = normalize_text(self.title, 1000)
        self.content = normalize_text(self.content, 100_000)
        self.url = self.url.strip()[:4000]
        self.published_at = self.published_at.strip()[:80]
        if not self.item_id:
            self.item_id = stable_item_id(self.source, self.url, self.title)

    def to_record(self) -> dict[str, Any]:
        return {
            "item_id": self.item_id,
            "source": self.source,
            "source_type": self.source_type,
            "title": self.title,
            "url": self.url,
            "content": self.content,
            "published_at": self.published_at,
            "collected_at": self.collected_at,
            "tags": json.dumps(self.tags, ensure_ascii=False),
            "metadata": json.dumps(self.metadata, ensure_ascii=False),
            "score": float(self.score),
            "priority_tier": self.priority_tier,
            "cluster_id": self.cluster_id,
            "summary": self.summary,
            "analysis_json": json.dumps(self.analysis, ensure_ascii=False),
        }

    def to_public_dict(self) -> dict[str, Any]:
        return self.model_dump()

    @classmethod
    def from_record(cls, row: dict[str, Any]) -> "Item":
        data = dict(row)
        for src_col, dst_col, default in (
            ("tags", "tags", []),
            ("metadata", "metadata", {}),
            ("analysis_json", "analysis", {}),
        ):
            raw = data.pop(src_col, None)
            if isinstance(raw, str):
                try:
                    data[dst_col] = json.loads(raw)
                except json.JSONDecodeError:
                    data[dst_col] = default
            elif raw is not None:
                data[dst_col] = raw
            else:
                data.setdefault(dst_col, default)
        if not data.get("source_type"):
            data["source_type"] = str(data.get("metadata", {}).get("source_kind", "rss"))
        if not data.get("priority_tier"):
            data["priority_tier"] = "P0" if float(data.get("score", 0)) >= 8.5 else ("P1" if float(data.get("score", 0)) >= 6.5 else "P2")
        return cls(**{k: v for k, v in data.items() if k in cls.model_fields})


class ProfileTopic(BaseModel):
    id: str
    name: str
    keywords: list[str] = Field(default_factory=list)
    weight: float = Field(default=1.0, ge=0.0, le=3.0)
    enabled: bool = True


class UserWorkContext(BaseModel):
    """Private user context describing who they are, what they are building, and their goals/constraints."""

    role_title: str = Field(default="", max_length=120)
    current_projects: str = Field(default="", max_length=1200)
    specific_focus: str = Field(default="", max_length=1600)
    current_goals: str = Field(default="", max_length=1200)
    focus_entities: list[str] = Field(default_factory=list, max_length=30)
    constraints_or_risks: str = Field(default="", max_length=800)
    source_doc_name: str = Field(default="", max_length=120)
    updated_at: str = Field(default="")

    @field_validator("focus_entities", mode="before")
    @classmethod
    def _clean_focus_entities(cls, v: Any) -> list[str]:
        if v is None:
            return []
        if isinstance(v, str):
            raw = re.split(r"[,，;；\n]+", v)
        elif isinstance(v, list):
            raw = [str(x) for x in v]
        else:
            raise ValueError("Expected list of strings")
        out: list[str] = []
        seen: set[str] = set()
        for elem in raw:
            s = elem.strip()[:60]
            if s and s.lower() not in seen:
                seen.add(s.lower())
                out.append(s)
        return out[:30]

    @property
    def is_filled(self) -> bool:
        return bool(
            (self.role_title or "").strip()
            or (self.current_projects or "").strip()
            or (self.specific_focus or "").strip()
            or (self.current_goals or "").strip()
            or (self.constraints_or_risks or "").strip()
            or any(str(x).strip() for x in (self.focus_entities or []))
        )


class UserProfile(BaseModel):
    profile_name: str = "argus-global-ai"
    topics: list[ProfileTopic] = Field(default_factory=list)
    muted_keywords: list[str] = Field(default_factory=list)
    muted_sources: list[str] = Field(default_factory=list)
    work_context: UserWorkContext = Field(default_factory=UserWorkContext)
    updated_at: str = Field(default_factory=utc_now)


class WebpageWatchConfig(BaseModel):
    watch_id: str
    name: str
    url: str
    category: str = "pricing-policy"
    css_selector: str = ""
    enabled: bool = True
    tags: list[str] = Field(default_factory=list)


class HunterBudget(BaseModel):
    max_queries: int = Field(default=6, ge=1, le=30)
    max_depth: int = Field(default=2, ge=1, le=4)
    max_concurrency: int = Field(default=3, ge=1, le=8)
    max_results_per_query: int = Field(default=6, ge=1, le=20)
    stop_after_candidates: int = Field(default=12, ge=1, le=50)
    timeout_seconds: float = Field(default=20.0, ge=5.0, le=120.0)


class DeliveryPolicy(BaseModel):
    timezone: str = "Asia/Shanghai"
    p0_threshold: float = 8.5
    p1_threshold: float = 6.5
    p2_threshold: float = 4.5
    quiet_hours_start: str = "23:00"
    quiet_hours_end: str = "07:30"
    p0_bypass_quiet_hours: bool = True
    max_pushes_per_hour: int = 8
    max_pushes_per_day: int = 40
    max_attempts: int = 4
    base_backoff_seconds: int = 30
    ntfy_base_url: str = "http://127.0.0.1:18521"
    ntfy_topic: str = "argus-intel"
    ntfy_auth_file: str = "data/secrets/ntfy.auth"
    ntfy_auth_origin: str = ""  # scheme://host:port the ntfy token belongs to; empty = not recorded yet
    apprise_urls_file: str = "data/secrets/apprise.urls"
    webhook_url_file: str = "data/secrets/webhook.url"
    webhook_url: str = ""
    obsidian_dir: str = "data/obsidian"
    timeout_seconds: float = 15.0
    daily_brief_hours: list[int] = Field(default_factory=lambda: [8, 20])
    weekly_brief_weekday: int = Field(default=6, ge=0, le=6)
    weekly_brief_hour: int = Field(default=20, ge=0, le=23)
    monthly_brief_day: int = Field(default=1, ge=1, le=28)
    hunter_daily_hour: int = Field(default=6, ge=0, le=23)
    backup_daily_hour: int = Field(default=3, ge=0, le=23)
    backup_keep_count: int = Field(default=14, ge=3, le=90)
    voice_enabled: bool = True
    voice_engine: str = "edge_tts"
    voice_name: str = "zh-CN-YunxiNeural"
    voice_rate: str = "+6%"
    voice_address_title: str = "指挥官"
    voice_auto_on_collect: bool = True
    voice_min_tier: str = "P1"
    mobile_public_base_url: str = ""
    tailscale_allowed_login: str = ""
    daily_llm_call_cap: int = Field(default=0, ge=0, le=1000)
    llm_provider: Literal["aurelis", "agy_cli"] = "aurelis"
    agy_model: str = "gemini-4-hydrogen-low"
    agy_fallback_to_aurelis: bool = False
    agu_strategy: Literal[
        "weekly_headroom",
        "concurrent_balance",
        "session_sticky",
        "sticky_priority",
        "manual_current",
    ] = "weekly_headroom"
    agu_exclude_accounts: list[str] = Field(default_factory=list, max_length=16)
    language: str = "zh-CN"

    @field_validator("agu_exclude_accounts", mode="after")
    @classmethod
    def _validate_agu_exclude_accounts(cls, v: list[str]) -> list[str]:
        import re as _re

        pat = _re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$", _re.IGNORECASE | _re.ASCII)
        out: list[str] = []
        seen: set[str] = set()
        for raw in v:
            s = str(raw or "").strip()
            if not s or not pat.fullmatch(s):
                raise ValueError(f"Invalid AGU seat identifier: {raw!r}")
            low = s.lower()
            if low not in seen:
                seen.add(low)
                out.append(s)
        return out

    @field_validator("language", mode="before")
    @classmethod
    def _clean_language(cls, v: Any) -> str:
        return normalize_language(str(v) if v is not None else None)


class LensCriteria(BaseModel):
    """Structured personalized intelligence filter criteria shared across 2D, 3D Jarvis, and Voice Broadcast."""

    scope: str = Field(default="signal", max_length=32)
    include_keywords: list[str] = Field(default_factory=list, max_length=20)
    exclude_keywords: list[str] = Field(default_factory=list, max_length=20)
    topics: list[str] = Field(default_factory=list, max_length=16)
    sources: list[str] = Field(default_factory=list, max_length=30)
    tiers: list[str] = Field(default_factory=list, max_length=3)
    min_score: float = Field(default=0.0, ge=0.0, le=10.0)
    hours_ago: int = Field(default=0, ge=0, le=2160)
    analysis_mode: str = Field(default="", max_length=16)
    unread_only: bool = False

    @field_validator("include_keywords", "exclude_keywords", "topics", "sources", mode="before")
    @classmethod
    def _clean_str_list(cls, v: Any) -> list[str]:
        if v is None:
            return []
        if isinstance(v, str):
            raw = re.split(r"[,，;；\n]+", v)
        elif isinstance(v, list):
            raw = [str(x) for x in v]
        else:
            raise ValueError("Expected list of strings")
        out: list[str] = []
        seen: set[str] = set()
        for item in raw:
            s = item.strip()[:80]
            if s and s.lower() not in seen:
                seen.add(s.lower())
                out.append(s)
        return out[:20]

    @field_validator("tiers", mode="before")
    @classmethod
    def _clean_tiers(cls, v: Any) -> list[str]:
        if v is None:
            return []
        raw = [v] if isinstance(v, str) else list(v)
        out: list[str] = []
        for t in raw:
            u = str(t).strip().upper()
            if u in {"P0", "P1", "P2"} and u not in out:
                out.append(u)
        return out

    @field_validator("scope", mode="before")
    @classmethod
    def _clean_scope(cls, v: Any) -> str:
        s = str(v or "signal").strip().lower()
        return s if s in {"signal", "signal_discovery", "discovery", "baseline", "diff", "active", "all"} else "signal"

    @field_validator("analysis_mode", mode="before")
    @classmethod
    def _clean_mode(cls, v: Any) -> str:
        s = str(v or "").strip().lower()
        return s if s in {"", "llm", "fallback", "legacy"} else ""


class SavedLens(BaseModel):
    """Persisted user intelligence filter lens that can also drive automatic mobile voice broadcasts."""

    lens_id: str
    name: str = Field(..., min_length=1, max_length=60)
    description: str = Field(default="", max_length=240)
    criteria: LensCriteria = Field(default_factory=LensCriteria)
    voice_auto_broadcast: bool = False
    pinned: bool = True
    is_builtin: bool = False
    created_at: str = Field(default_factory=utc_now)
    updated_at: str = Field(default_factory=utc_now)
