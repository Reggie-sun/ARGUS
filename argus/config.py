"""Configuration loading for ARGUS.

Secrets are read strictly from 0600 files or process environment variables and
are NEVER serialized to config files, SQLite, or logs.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .models import DeliveryPolicy, HunterBudget, ProfileTopic, UserProfile, WebpageWatchConfig
from .security import read_secret_file, validate_aurelis_base_url

DEFAULT_LLM_BASE_URL = "https://api.openai.com/v1"
DEFAULT_LLM_MODEL = "gpt-4o-mini"
DEFAULT_LLM_KEY_FILE = "data/secrets/llm.key"

# Backward-compatible aliases
DEFAULT_AURELIS_BASE_URL = DEFAULT_LLM_BASE_URL
DEFAULT_AURELIS_MODEL = DEFAULT_LLM_MODEL
DEFAULT_AURELIS_KEY_FILE = DEFAULT_LLM_KEY_FILE


def default_profile_topics() -> list[ProfileTopic]:
    """Pre-seeded 10 intelligence directions requested by the operator."""
    return [
        ProfileTopic(id="ai-industry", name="AI 行业", keywords=["AI", "LLM", "foundation model", "AGI", "人工智能", "大模型", "inference", "benchmark"], weight=1.4),
        ProfileTopic(id="frontier-labs", name="OpenAI / Anthropic / Google / DeepSeek", keywords=["OpenAI", "Anthropic", "Claude", "Google", "Gemini", "DeepSeek", "xAI", "Meta AI", "GPT"], weight=1.6),
        ProfileTopic(id="ai-agent-harness", name="AI Agent / Coding Agent / Harness", keywords=["AI agent", "coding agent", "Claude Code", "Codex", "MCP", "harness", "tool use", "multi-agent", "SWE-bench", "OpenClaw"], weight=1.8),
        ProfileTopic(id="github-oss", name="GitHub 开源项目", keywords=["open source", "GitHub", "release", "MIT", "Apache-2.0", "repository", "v1", "v2", "开源"], weight=1.4),
        ProfileTopic(id="ai-video-image", name="AI 视频和图像生成", keywords=["video generation", "image generation", "Sora", "Veo", "Kling", "Runway", "Flux", "ComfyUI", "diffusion", "视频生成", "图像生成"], weight=1.3),
        ProfileTopic(id="ai-products-startups", name="AI 产品和创业机会", keywords=["startup", "launch", "AI product", "SaaS", "funding", "Series A", "YC", "indie", "创业", "变现"], weight=1.2),
        ProfileTopic(id="business-models", name="商业模式", keywords=["business model", "unit economics", "monetization", "ARR", "revenue", "margin", "subscription", "商业模式"], weight=1.2),
        ProfileTopic(id="competitors", name="竞争对手", keywords=["Cursor", "Windsurf", "Devin", "Perplexity", "Kimi", "MiniMax", "Qwen", "GLM", "豆包", "智谱", "API relay", "gateway"], weight=1.4),
        ProfileTopic(id="policy-compliance", name="政策和合规", keywords=["regulation", "policy", "compliance", "AI Act", "export control", "copyright", "antitrust", "safety case", "合规", "监管", "政策"], weight=1.3),
        ProfileTopic(id="pricing-service-changes", name="产品价格与服务变化", keywords=["pricing", "price cut", "rate limit", "deprecation", "quota", "API price", "free tier", "降价", "调价", "停服", "条款变更"], weight=1.7),
    ]


def _env_bool(name: str, default: bool = False) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


@dataclass(slots=True)
class SourceConfig:
    kind: str
    name: str
    url: str = ""
    enabled: bool = True
    max_items: int = 20
    tags: list[str] = field(default_factory=list)
    repo: str = ""
    branch: str = ""
    channel: str = ""
    subreddit: str = ""
    extract_full_text: bool = False
    min_score: int = 0
    disabled_reason: str = ""

    @classmethod
    def from_mapping(cls, value: dict[str, Any]) -> "SourceConfig":
        kind = str(value.get("kind", "rss")).strip().lower()
        name = str(value.get("name") or value.get("url") or value.get("repo") or value.get("channel") or kind).strip()
        return cls(
            kind=kind,
            name=name,
            url=str(value.get("url", "")).strip(),
            enabled=bool(value.get("enabled", True)),
            max_items=max(1, min(int(value.get("max_items", 20)), 100)),
            tags=[str(tag)[:80] for tag in value.get("tags", []) if str(tag).strip()],
            repo=str(value.get("repo", "")).strip(),
            branch=str(value.get("branch", "")).strip()[:120],
            channel=str(value.get("channel", "")).strip(),
            subreddit=str(value.get("subreddit", "")).strip(),
            extract_full_text=bool(value.get("extract_full_text", False)),
            min_score=int(value.get("min_score", 0)),
            disabled_reason=str(value.get("disabled_reason", "")).strip()[:240],
        )


def default_sources() -> list[SourceConfig]:
    return [
        SourceConfig(kind="horizon_hn", name="Hacker News (Horizon + Comments)", max_items=12, min_score=40, tags=["tech", "ai"]),
        SourceConfig(kind="horizon_rss", name="Simon Willison Weblog", url="https://simonwillison.net/atom/everything/", max_items=8, tags=["ai-agent", "oss"]),
        SourceConfig(kind="horizon_rss", name="OpenAI News", url="https://openai.com/news/rss.xml", max_items=8, tags=["frontier-labs", "openai"]),
        SourceConfig(kind="horizon_rss", name="Google AI Blog", url="https://blog.google/technology/ai/rss/", max_items=8, tags=["frontier-labs", "google"]),
        SourceConfig(kind="horizon_rss", name="Hacker News RSS", url="https://news.ycombinator.com/rss", max_items=12, tags=["tech", "oss"]),
        SourceConfig(kind="horizon_github_release", name="Horizon Releases", repo="Thysrael/Horizon", max_items=5, tags=["github-oss"]),
        SourceConfig(kind="horizon_github_release", name="Astral uv Releases", repo="astral-sh/uv", max_items=5, tags=["github-oss"]),
        SourceConfig(kind="github_trending", name="GitHub Trending Daily", url="https://github.com/trending?since=daily", max_items=10, tags=["github-oss"]),
        SourceConfig(kind="horizon_telegram", name="Telegram: 科技资讯 (zaihuapd)", channel="zaihuapd", max_items=10, tags=["telegram", "tech"]),
        SourceConfig(kind="youtube_atom", name="YouTube: OpenAI", url="https://www.youtube.com/feeds/videos.xml?channel_id=UCXZCJLdBC09xxGZ6gcdrc6A", max_items=5, tags=["youtube", "openai"]),
        SourceConfig(kind="bilibili_popular", name="Bilibili 热门科技", url="https://api.bilibili.com/x/web-interface/popular?ps=10&pn=1", max_items=8, tags=["bilibili", "video"]),
        SourceConfig(kind="horizon_reddit", name="Reddit r/LocalLLaMA", subreddit="LocalLLaMA", max_items=8, min_score=30, tags=["reddit", "ai-industry"], enabled=True),
    ]


def default_webpage_watches() -> list[WebpageWatchConfig]:
    return [
        WebpageWatchConfig(
            watch_id="deepseek-pricing",
            name="DeepSeek API 定价页",
            url="https://api-docs.deepseek.com/quick_start/pricing",
            category="pricing-service-changes",
            tags=["pricing", "deepseek"],
        ),
        WebpageWatchConfig(
            watch_id="anthropic-release-notes",
            name="Anthropic 官方发布说明与政策变更",
            url="https://docs.anthropic.com/en/release-notes/overview",
            category="policy-compliance",
            tags=["anthropic", "release-notes", "policy"],
        ),
    ]


def _normalize_url_origin(url: str) -> tuple[str, str, int] | None:
    """Return canonical (scheme, idna_host, effective_port) origin tuple for strict provider matching."""
    raw = (url or "").strip()
    if not raw:
        return None
    try:
        parsed = urlsplit(raw)
        port = parsed.port
    except ValueError:
        return None
    scheme = (parsed.scheme or "").lower()
    raw_host = (parsed.hostname or "").strip().rstrip(".")
    if scheme not in {"http", "https"} or not raw_host:
        return None
    try:
        host = raw_host.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError:
        host = raw_host.lower()
    eff_port = port if port is not None else (443 if scheme == "https" else 80)
    return (scheme, host, eff_port)


def _origin_matches_env(eff_origin: tuple[str, str, int] | None, env_url_var: str) -> bool:
    if eff_origin is None:
        return False
    env_origin = _normalize_url_origin(os.getenv(env_url_var, ""))
    return env_origin is not None and env_origin == eff_origin


def resolve_aurelis_api_key(
    key_file: str = "",
    *,
    base_url: str = "",
    explicit_key_file: bool = False,
) -> str:
    """Resolve OpenAI-compatible LLM API key strictly bound to the target provider origin.

    Safeguards against cross-provider key exfiltration:
    - ARGUS_LLM_API_KEY applies to whatever effective base_url ARGUS is configured to call.
    - AURELIS_API_KEY and ARGUS_AURELIS_KEY_FILE are ONLY used when targeting aurelisapi.com,
      matching AURELIS_BASE_URL's canonical origin, or when base_url is omitted in legacy direct calls.
    - OPENAI_API_KEY is ONLY used when targeting https://api.openai.com:443 OR when
      OPENAI_BASE_URL's canonical origin strictly equals the effective target base_url origin.
    - When an explicit key file is configured (via env or non-default config) and is missing/empty,
      resolution fails closed (returns "") instead of silently falling back to another provider's key.
    """
    eff_origin = _normalize_url_origin(base_url)
    eff_host = eff_origin[1] if eff_origin else ""
    aurelis_eligible = (
        not base_url
        or eff_origin == ("https", "aurelisapi.com", 443)
        or _origin_matches_env(eff_origin, "AURELIS_BASE_URL")
    )
    openai_eligible = (
        eff_origin == ("https", "api.openai.com", 443)
        or _origin_matches_env(eff_origin, "OPENAI_BASE_URL")
    )

    # 1. Explicit key-file configuration ALWAYS takes precedence and fails closed if missing
    # (never falls back to ARGUS_LLM_API_KEY / AURELIS_API_KEY / OPENAI_API_KEY)
    env_llm_key_file = os.getenv("ARGUS_LLM_KEY_FILE", "").strip()
    if env_llm_key_file:
        return read_secret_file(env_llm_key_file, require_strict_mode=True)

    env_aurelis_key_file = os.getenv("ARGUS_AURELIS_KEY_FILE", "").strip()
    if env_aurelis_key_file and aurelis_eligible:
        return read_secret_file(env_aurelis_key_file, require_strict_mode=True)

    kf = key_file.strip()
    is_default_placeholder = kf in {"", DEFAULT_LLM_KEY_FILE}
    if explicit_key_file or (kf and not is_default_placeholder):
        return read_secret_file(kf, require_strict_mode=True) if kf else ""

    # 2. Explicit ARGUS-scoped API key env var
    argus_env_key = os.getenv("ARGUS_LLM_API_KEY", "").strip()
    if argus_env_key:
        return argus_env_key

    # 3. Provider-bound AURELIS_API_KEY (never sent to OpenAI/DeepSeek/etc. unless AURELIS_BASE_URL matches)
    if aurelis_eligible:
        aurelis_env_key = os.getenv("AURELIS_API_KEY", "").strip()
        if aurelis_env_key:
            return aurelis_env_key

    # 4. Default placeholder key_file (data/secrets/llm.key) if present
    if kf:
        val = read_secret_file(kf, require_strict_mode=True)
        if val:
            return val

    # 5. Provider-bound OPENAI_API_KEY (strictly normalized origin match)
    if openai_eligible:
        openai_key = os.getenv("OPENAI_API_KEY", "").strip()
        if openai_key:
            return openai_key

    # 6. Default neutral local key file (and Aurelis default file ONLY when targeting aurelisapi.com)
    if not kf:
        val = read_secret_file(DEFAULT_LLM_KEY_FILE, require_strict_mode=True)
        if val:
            return val
    if eff_host == "aurelisapi.com":
        val = read_secret_file("data/secrets/aurelis.key", require_strict_mode=True)
        if val:
            return val
    return ""


resolve_llm_api_key = resolve_aurelis_api_key


@dataclass(slots=True)
class Settings:
    db_path: Path = Path("data/argus.sqlite3")
    obsidian_dir: Path = Path("data/obsidian")
    config_path: Path = Path("argus.config.json")
    profile: UserProfile = field(default_factory=lambda: UserProfile(topics=default_profile_topics()))
    sources: list[SourceConfig] = field(default_factory=default_sources)
    webpage_watches: list[WebpageWatchConfig] = field(default_factory=default_webpage_watches)
    hunter: HunterBudget = field(default_factory=HunterBudget)
    delivery: DeliveryPolicy = field(default_factory=DeliveryPolicy)
    aurelis_base_url: str = DEFAULT_AURELIS_BASE_URL
    aurelis_api_key: str = ""
    aurelis_key_file: str = DEFAULT_AURELIS_KEY_FILE
    aurelis_model: str = DEFAULT_AURELIS_MODEL
    llm_enabled: bool = True
    llm_max_items_per_run: int = 0
    llm_max_tokens: int = 3072
    request_timeout_seconds: float = 20.0
    max_items_per_run: int = 100
    collection_hours: int = 48
    allow_test_aurelis_hosts: set[str] | None = None

    @property
    def keywords(self) -> list[str]:
        kws: list[str] = []
        for topic in self.profile.topics:
            if topic.enabled:
                kws.extend(topic.keywords)
        return kws

    @classmethod
    def load(
        cls,
        path: str | Path | None = None,
        *,
        validate_aurelis_host: bool = True,
        load_secrets: bool = True,
        create_dirs: bool = True,
    ) -> "Settings":
        raw: dict[str, Any] = {}
        explicit_path = path or os.getenv("ARGUS_CONFIG_PATH")
        cfg_path = Path(explicit_path or "argus.config.json")
        load_path = cfg_path
        if not load_path.exists() and not explicit_path:
            example_path = Path("argus.config.example.json")
            if example_path.exists():
                load_path = example_path
        if load_path.exists():
            with load_path.open("r", encoding="utf-8") as handle:
                loaded = json.load(handle)
            if not isinstance(loaded, dict):
                raise ValueError("ARGUS config must be a JSON object")
            raw = loaded

        raw_sources = raw.get("sources")
        if isinstance(raw_sources, list) and raw_sources:
            sources = [SourceConfig.from_mapping(item) for item in raw_sources if isinstance(item, dict)]
        else:
            sources = default_sources()

        raw_watches = raw.get("webpage_watches")
        if isinstance(raw_watches, list):
            watches = [WebpageWatchConfig.model_validate(w) for w in raw_watches]
        else:
            watches = default_webpage_watches()

        raw_profile = raw.get("profile")
        if isinstance(raw_profile, dict) and raw_profile.get("topics"):
            profile = UserProfile.model_validate(raw_profile)
        else:
            profile = UserProfile(
                profile_name=str(raw.get("profile_name", "argus-global-ai")),
                topics=default_profile_topics(),
            )
            if isinstance(raw.get("keywords"), list) and raw["keywords"]:
                profile.topics.append(
                    ProfileTopic(id="custom", name="自定义关键词", keywords=[str(k) for k in raw["keywords"]], weight=1.5)
                )

        hunter_raw = raw.get("hunter", {})
        hunter = HunterBudget.model_validate(hunter_raw) if isinstance(hunter_raw, dict) else HunterBudget()

        delivery_raw = dict(raw.get("delivery", {})) if isinstance(raw.get("delivery"), dict) else {}
        if os.getenv("ARGUS_NTFY_BASE_URL"):
            delivery_raw["ntfy_base_url"] = os.getenv("ARGUS_NTFY_BASE_URL")
        if os.getenv("ARGUS_NTFY_TOPIC"):
            delivery_raw["ntfy_topic"] = os.getenv("ARGUS_NTFY_TOPIC")
        if os.getenv("ARGUS_NTFY_AUTH_FILE"):
            delivery_raw["ntfy_auth_file"] = os.getenv("ARGUS_NTFY_AUTH_FILE")
        if os.getenv("ARGUS_APPRISE_URLS_FILE"):
            delivery_raw["apprise_urls_file"] = os.getenv("ARGUS_APPRISE_URLS_FILE")
        if os.getenv("ARGUS_WEBHOOK_URL"):
            delivery_raw["webhook_url"] = os.getenv("ARGUS_WEBHOOK_URL")
        if os.getenv("ARGUS_OBSIDIAN_DIR"):
            delivery_raw["obsidian_dir"] = os.getenv("ARGUS_OBSIDIAN_DIR")
        if os.getenv("ARGUS_TIMEZONE"):
            delivery_raw["timezone"] = os.getenv("ARGUS_TIMEZONE")
        if os.getenv("ARGUS_LANGUAGE"):
            delivery_raw["language"] = os.getenv("ARGUS_LANGUAGE")
        delivery = DeliveryPolicy.model_validate(delivery_raw)

        raw_base_url = str(raw.get("llm_base_url") or raw.get("aurelis_base_url") or DEFAULT_LLM_BASE_URL).strip()
        base_url = (
            os.getenv("ARGUS_LLM_BASE_URL")
            or os.getenv("AURELIS_BASE_URL")
            or os.getenv("OPENAI_BASE_URL")
            or raw_base_url
        ).strip()
        if validate_aurelis_host and base_url:
            base_url = validate_aurelis_base_url(base_url)

        # Prevent sending a stale config key_file to a different provider when env overrides base_url
        cfg_origin = _normalize_url_origin(raw_base_url)
        eff_origin = _normalize_url_origin(base_url)
        origin_overridden = cfg_origin is not None and eff_origin is not None and cfg_origin != eff_origin
        cfg_key_file = str(raw.get("llm_key_file") or raw.get("aurelis_key_file") or "").strip()
        env_key_file = (os.getenv("ARGUS_LLM_KEY_FILE") or "").strip()
        if not env_key_file and (
            eff_origin == ("https", "aurelisapi.com", 443)
            or _origin_matches_env(eff_origin, "AURELIS_BASE_URL")
        ):
            env_key_file = (os.getenv("ARGUS_AURELIS_KEY_FILE") or "").strip()

        if env_key_file:
            key_file = env_key_file
            explicit_kf = True
        elif cfg_key_file and not origin_overridden:
            key_file = cfg_key_file
            explicit_kf = cfg_key_file != DEFAULT_LLM_KEY_FILE
        else:
            key_file = "" if origin_overridden else DEFAULT_LLM_KEY_FILE
            explicit_kf = False

        api_key = (
            resolve_aurelis_api_key(key_file, base_url=base_url, explicit_key_file=explicit_kf)
            if load_secrets
            else ""
        )

        raw_model = raw.get("llm_model") or raw.get("aurelis_model") or DEFAULT_LLM_MODEL
        model_name = (
            os.getenv("ARGUS_LLM_MODEL")
            or os.getenv("AURELIS_MODEL")
            or os.getenv("OPENAI_MODEL")
            or str(raw_model)
        ).strip()

        db_path = Path(os.getenv("ARGUS_DB_PATH", raw.get("db_path", "data/argus.sqlite3")))
        obsidian_dir = Path(delivery.obsidian_dir)
        if create_dirs:
            db_path.parent.mkdir(parents=True, exist_ok=True)
            obsidian_dir.mkdir(parents=True, exist_ok=True)

        return cls(
            db_path=db_path,
            obsidian_dir=obsidian_dir,
            config_path=cfg_path,
            profile=profile,
            sources=sources,
            webpage_watches=watches,
            hunter=hunter,
            delivery=delivery,
            aurelis_base_url=base_url,
            aurelis_api_key=api_key,
            aurelis_key_file=key_file,
            aurelis_model=model_name,
            llm_enabled=_env_bool("ARGUS_LLM_ENABLED", bool(raw.get("llm_enabled", True))),
            llm_max_items_per_run=max(0, min(_env_int("ARGUS_LLM_MAX_ITEMS", int(raw.get("llm_max_items_per_run", 0))), 500)),
            llm_max_tokens=max(1024, min(_env_int("ARGUS_LLM_MAX_TOKENS", int(raw.get("llm_max_tokens", 3072))), 8192)),
            request_timeout_seconds=float(os.getenv("ARGUS_REQUEST_TIMEOUT", raw.get("request_timeout_seconds", 20))),
            max_items_per_run=max(1, min(_env_int("ARGUS_MAX_ITEMS", int(raw.get("max_items_per_run", 100))), 500)),
            collection_hours=max(1, min(int(raw.get("collection_hours", 48)), 336)),
        )

    def persist_delivery_policy(self) -> None:
        """Atomically persist strictly non-secret DeliveryPolicy updates back to argus.config.json (mkstemp + fsync)."""
        import tempfile
        import threading

        lock = getattr(Settings, "_persist_lock", None)
        if lock is None:
            lock = threading.Lock()
            setattr(Settings, "_persist_lock", lock)

        with lock:
            cfg_path = Path(self.config_path)
            cfg_path.parent.mkdir(parents=True, exist_ok=True)
            raw: dict[str, Any] = {}
            if cfg_path.exists():
                with cfg_path.open("r", encoding="utf-8") as handle:
                    loaded = json.load(handle)
                if isinstance(loaded, dict):
                    raw = loaded
            # Strip raw webhook_url secret from public JSON config (stored strictly in 0600 webhook_url_file)
            safe_delivery = self.delivery.model_dump(mode="json")
            safe_delivery["webhook_url"] = ""
            raw["delivery"] = safe_delivery
            fd, tmp_name = tempfile.mkstemp(prefix=f".{cfg_path.name}.", suffix=".tmp", dir=str(cfg_path.parent))
            tmp_path = Path(tmp_name)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(json.dumps(raw, ensure_ascii=False, indent=2) + "\n")
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(str(tmp_path), str(cfg_path))
            except BaseException:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
                raise
