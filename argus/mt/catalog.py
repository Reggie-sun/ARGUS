"""Curated, SSRF-safe, License-Audited Public Source Catalog & Versioned Domain Packs for ARGUS Route B.

Security & Licensing Invariants:
- LLM blueprint compilers may ONLY reference `catalog_id` entries registered here
  and NEVER invent arbitrary RSS/Atom/webpage URLs.
- Every catalog source declares an explicit default-deny `LicensePolicy` covering
  `allow_ingest`, `allow_store_full_text`, `allow_llm_process`, `allow_display_in_app`,
  and `allow_export`. Unknown or unreviewed sources fail closed.
- Domain packs are versioned and declare self-service `DomainFacetSpec` options that
  deterministically drive source bindings, topic weights, and report templates—so any
  user can configure their own intelligence radar without developer mediation.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .models import LicensePolicy, LicenseStageKind, PerspectiveKind
from .store import MultiTenantStore


def _make_license(
    *,
    license_class: str,
    allow_ingest: bool,
    allow_store_full_text: bool,
    allow_llm_process: bool,
    allow_display_in_app: bool,
    allow_export: bool,
    terms_url: str = "",
    reviewed_at: str = "2026-12-30",
) -> LicensePolicy:
    return LicensePolicy(
        license_class=license_class,
        allow_ingest=allow_ingest,
        allow_store_full_text=allow_store_full_text,
        allow_llm_process=allow_llm_process,
        allow_display_in_app=allow_display_in_app,
        allow_export=allow_export,
        terms_url=terms_url,
        reviewed_at=reviewed_at,
    )


_LIC_US_GOV_PUBLIC_DOMAIN = _make_license(
    license_class="us_gov_public_domain",
    allow_ingest=True,
    allow_store_full_text=False,  # Store official headline + summary + canonical attribution URL only
    allow_llm_process=True,
    allow_display_in_app=True,
    allow_export=True,
    terms_url="https://www.usa.gov/government-copyright",
)

_LIC_CENTRAL_BANK_OPEN = _make_license(
    license_class="central_bank_open",
    allow_ingest=True,
    allow_store_full_text=False,
    allow_llm_process=True,
    allow_display_in_app=True,
    allow_export=True,
    terms_url="https://www.ecb.europa.eu/home/disclaimer/html/index.en.html",
)

_LIC_PUBLIC_TECH_FEED = _make_license(
    license_class="public_tech_feed",
    allow_ingest=True,
    allow_store_full_text=False,
    allow_llm_process=True,
    allow_display_in_app=True,
    allow_export=True,
)

_LIC_OPEN_OSS_RELEASE = _make_license(
    license_class="open_oss",
    allow_ingest=True,
    allow_store_full_text=False,
    allow_llm_process=True,
    allow_display_in_app=True,
    allow_export=True,
)


def check_source_license(policy_raw: dict[str, Any] | LicensePolicy | None, stage: LicenseStageKind) -> bool:
    """Unified default-deny license gate invoked across ingest, LLM, commit, display, and export."""
    if policy_raw is None:
        return False
    try:
        pol = policy_raw if isinstance(policy_raw, LicensePolicy) else LicensePolicy.model_validate(policy_raw)
    except Exception:
        return False
    return pol.allows(stage)


@dataclass(frozen=True, slots=True)
class CatalogSource:
    catalog_id: str
    canonical_key: str
    kind: str
    name: str
    domain_pack: str
    url: str = ""
    repo: str = ""
    channel: str = ""
    language: str = "en"
    perspectives: tuple[str, ...] = ("research", "engineering", "business", "investor")
    tags: tuple[str, ...] = ()
    is_public_showcase: bool = False
    license_policy: LicensePolicy = field(default_factory=_LIC_PUBLIC_TECH_FEED.model_copy)
    fetch_interval_minutes: int = 60
    publisher_origin: str = ""


@dataclass(frozen=True, slots=True)
class FacetOptionSpec:
    option_id: str
    label_zh: str
    label_en: str
    coverage_status: str = "live_ready"  # live_ready | macro_ready | limited | coming_soon
    coverage_note_zh: str = ""
    catalog_source_ids: tuple[str, ...] = ()
    extra_keywords: tuple[str, ...] = ()
    extra_topics: tuple[dict[str, Any], ...] = ()


@dataclass(frozen=True, slots=True)
class DomainFacetSpec:
    facet_id: str
    label_zh: str
    label_en: str
    multi_select: bool = True
    default_option_ids: tuple[str, ...] = ()
    options: tuple[FacetOptionSpec, ...] = ()


@dataclass(frozen=True, slots=True)
class StarterPack:
    pack_id: str
    name_zh: str
    name_en: str
    tagline_zh: str
    example_intent_zh: str
    domain_keywords: tuple[str, ...]
    default_topics: tuple[dict[str, Any], ...]
    default_anti_noise: tuple[str, ...]
    hunter_seeds: tuple[tuple[str, str], ...]
    version: str = "1.0"
    default_perspective: PerspectiveKind = "engineering"
    report_template_id: str = "general_intel_brief"
    honest_scope_notice_zh: str = ""
    context_profile_hints: dict[str, str] = field(default_factory=dict)
    facets: tuple[DomainFacetSpec, ...] = ()


CATALOG_SOURCES: dict[str, CatalogSource] = {
    # ---------------- AI Frontier & Coding Agent ----------------
    "cat-openai-news": CatalogSource(
        catalog_id="cat-openai-news",
        canonical_key="rss:https://openai.com/news/rss.xml",
        kind="horizon_rss",
        name="OpenAI News",
        domain_pack="ai-frontier",
        url="https://openai.com/news/rss.xml",
        language="en",
        perspectives=("research", "engineering", "business", "investor"),
        tags=("frontier-labs", "openai", "models", "pricing"),
        is_public_showcase=True,
        license_policy=_LIC_PUBLIC_TECH_FEED,
        publisher_origin="openai.com",
    ),
    "cat-google-ai": CatalogSource(
        catalog_id="cat-google-ai",
        canonical_key="rss:https://blog.google/technology/ai/rss/",
        kind="horizon_rss",
        name="Google AI Blog",
        domain_pack="ai-frontier",
        url="https://blog.google/technology/ai/rss/",
        language="en",
        perspectives=("research", "engineering", "business", "investor"),
        tags=("frontier-labs", "google", "gemini"),
        is_public_showcase=True,
        license_policy=_LIC_PUBLIC_TECH_FEED,
        publisher_origin="blog.google",
    ),
    "cat-deepmind": CatalogSource(
        catalog_id="cat-deepmind",
        canonical_key="rss:https://deepmind.google/blog/rss.xml",
        kind="horizon_rss",
        name="Google DeepMind Blog",
        domain_pack="ai-frontier",
        url="https://deepmind.google/blog/rss.xml",
        language="en",
        perspectives=("research", "engineering"),
        tags=("frontier-labs", "deepmind", "research"),
        is_public_showcase=True,
        license_policy=_LIC_PUBLIC_TECH_FEED,
        publisher_origin="deepmind.google",
    ),
    "cat-qwen-blog": CatalogSource(
        catalog_id="cat-qwen-blog",
        canonical_key="rss:https://qwenlm.github.io/blog/index.xml",
        kind="horizon_rss",
        name="Qwen 官方博客",
        domain_pack="ai-frontier",
        url="https://qwenlm.github.io/blog/index.xml",
        language="zh",
        perspectives=("research", "engineering", "business"),
        tags=("frontier-labs", "qwen", "open-source"),
        is_public_showcase=True,
        license_policy=_LIC_OPEN_OSS_RELEASE,
        publisher_origin="qwenlm.github.io",
    ),
    "cat-hf-papers": CatalogSource(
        catalog_id="cat-hf-papers",
        canonical_key="hf:daily_papers",
        kind="hf_daily_papers",
        name="HuggingFace Daily Papers",
        domain_pack="ai-frontier",
        url="https://huggingface.co/api/daily_papers?limit=10",
        language="en",
        perspectives=("research", "engineering"),
        tags=("papers", "benchmarks", "open-source"),
        is_public_showcase=True,
        license_policy=_LIC_OPEN_OSS_RELEASE,
        publisher_origin="huggingface.co",
    ),
    "cat-simon-willison": CatalogSource(
        catalog_id="cat-simon-willison",
        canonical_key="rss:https://simonwillison.net/atom/everything/",
        kind="horizon_rss",
        name="Simon Willison Weblog",
        domain_pack="ai-frontier",
        url="https://simonwillison.net/atom/everything/",
        language="en",
        perspectives=("engineering", "research"),
        tags=("ai-agent", "llm-tools", "open-source"),
        is_public_showcase=True,
        license_policy=_LIC_PUBLIC_TECH_FEED,
        publisher_origin="simonwillison.net",
    ),
    "cat-claude-code": CatalogSource(
        catalog_id="cat-claude-code",
        canonical_key="github_release:anthropics/claude-code",
        kind="horizon_github_release",
        name="Claude Code Releases",
        domain_pack="ai-frontier",
        url="https://github.com/anthropics/claude-code",
        repo="anthropics/claude-code",
        language="en",
        perspectives=("engineering", "business"),
        tags=("coding-agent", "anthropic", "harness"),
        is_public_showcase=True,
        license_policy=_LIC_OPEN_OSS_RELEASE,
        publisher_origin="github.com/anthropics",
    ),
    "cat-openai-codex": CatalogSource(
        catalog_id="cat-openai-codex",
        canonical_key="github_release:openai/codex",
        kind="horizon_github_release",
        name="OpenAI Codex Releases",
        domain_pack="ai-frontier",
        url="https://github.com/openai/codex",
        repo="openai/codex",
        language="en",
        perspectives=("engineering", "business"),
        tags=("coding-agent", "openai", "harness"),
        is_public_showcase=True,
        license_policy=_LIC_OPEN_OSS_RELEASE,
        publisher_origin="github.com/openai",
    ),
    "cat-vllm": CatalogSource(
        catalog_id="cat-vllm",
        canonical_key="github_release:vllm-project/vllm",
        kind="horizon_github_release",
        name="vLLM 推理引擎 Releases",
        domain_pack="ai-frontier",
        url="https://github.com/vllm-project/vllm",
        repo="vllm-project/vllm",
        language="en",
        perspectives=("engineering", "research"),
        tags=("inference", "open-source", "llm"),
        is_public_showcase=True,
        license_policy=_LIC_OPEN_OSS_RELEASE,
        publisher_origin="github.com/vllm-project",
    ),
    "cat-anthropic-status": CatalogSource(
        catalog_id="cat-anthropic-status",
        canonical_key="rss:https://status.anthropic.com/history.atom",
        kind="horizon_rss",
        name="Anthropic Status & Service Changes",
        domain_pack="ai-frontier",
        url="https://status.anthropic.com/history.atom",
        language="en",
        perspectives=("engineering", "business", "investor"),
        tags=("pricing-service", "anthropic"),
        license_policy=_LIC_PUBLIC_TECH_FEED,
        publisher_origin="status.anthropic.com",
    ),
    # ---------------- Indie SaaS & Global Product Building ----------------
    "cat-product-hunt": CatalogSource(
        catalog_id="cat-product-hunt",
        canonical_key="rss:https://www.producthunt.com/feed",
        kind="horizon_rss",
        name="Product Hunt Daily",
        domain_pack="indie-saas",
        url="https://www.producthunt.com/feed",
        language="en",
        perspectives=("business", "investor", "engineering"),
        tags=("saas", "launch", "indie", "products"),
        license_policy=_LIC_PUBLIC_TECH_FEED,
        publisher_origin="producthunt.com",
    ),
    "cat-techcrunch-ai": CatalogSource(
        catalog_id="cat-techcrunch-ai",
        canonical_key="rss:https://techcrunch.com/category/artificial-intelligence/feed/",
        kind="horizon_rss",
        name="TechCrunch AI & Startups",
        domain_pack="indie-saas",
        url="https://techcrunch.com/category/artificial-intelligence/feed/",
        language="en",
        perspectives=("business", "investor"),
        tags=("startups", "funding", "saas", "monetization"),
        license_policy=_LIC_PUBLIC_TECH_FEED,
        publisher_origin="techcrunch.com",
    ),
    "cat-hn-front": CatalogSource(
        catalog_id="cat-hn-front",
        canonical_key="hn:frontpage",
        kind="horizon_hn",
        name="Hacker News Top Stories",
        domain_pack="indie-saas",
        url="https://news.ycombinator.com/rss",
        language="en",
        perspectives=("engineering", "business", "investor"),
        tags=("startups", "indie", "engineering", "tech"),
        license_policy=_LIC_PUBLIC_TECH_FEED,
        publisher_origin="news.ycombinator.com",
    ),
    "cat-cloudflare-blog": CatalogSource(
        catalog_id="cat-cloudflare-blog",
        canonical_key="rss:https://blog.cloudflare.com/rss/",
        kind="horizon_rss",
        name="Cloudflare Official Blog",
        domain_pack="indie-saas",
        url="https://blog.cloudflare.com/rss/",
        language="en",
        perspectives=("engineering", "business"),
        tags=("infra", "edge", "saas", "security"),
        license_policy=_LIC_PUBLIC_TECH_FEED,
        publisher_origin="blog.cloudflare.com",
    ),
    "cat-stripe-blog": CatalogSource(
        catalog_id="cat-stripe-blog",
        canonical_key="rss:https://stripe.com/blog/feed.rss",
        kind="horizon_rss",
        name="Stripe Official Blog",
        domain_pack="indie-saas",
        url="https://stripe.com/blog/feed.rss",
        language="en",
        perspectives=("business", "investor", "engineering"),
        tags=("payments", "monetization", "saas", "global-expansion"),
        license_policy=_LIC_PUBLIC_TECH_FEED,
        publisher_origin="stripe.com",
    ),
    # ---------------- Embodied AI, Robotics & Deep Tech ----------------
    "cat-hf-lerobot": CatalogSource(
        catalog_id="cat-hf-lerobot",
        canonical_key="github_release:huggingface/lerobot",
        kind="horizon_github_release",
        name="HuggingFace LeRobot Releases",
        domain_pack="embodied-robotics",
        url="https://github.com/huggingface/lerobot",
        repo="huggingface/lerobot",
        language="en",
        perspectives=("research", "engineering"),
        tags=("robotics", "embodied-ai", "open-source", "vla"),
        license_policy=_LIC_OPEN_OSS_RELEASE,
        publisher_origin="github.com/huggingface",
    ),
    "cat-ieee-robotics": CatalogSource(
        catalog_id="cat-ieee-robotics",
        canonical_key="rss:https://spectrum.ieee.org/feeds/topic/robotics.rss",
        kind="horizon_rss",
        name="IEEE Spectrum Robotics",
        domain_pack="embodied-robotics",
        url="https://spectrum.ieee.org/feeds/topic/robotics.rss",
        language="en",
        perspectives=("research", "engineering", "investor"),
        tags=("robotics", "humanoid", "hardware", "embodied-ai"),
        license_policy=_LIC_PUBLIC_TECH_FEED,
        publisher_origin="spectrum.ieee.org",
    ),
    "cat-nvidia-blog": CatalogSource(
        catalog_id="cat-nvidia-blog",
        canonical_key="rss:https://blogs.nvidia.com/feed/",
        kind="horizon_rss",
        name="NVIDIA Official Blog",
        domain_pack="embodied-robotics",
        url="https://blogs.nvidia.com/feed/",
        language="en",
        perspectives=("engineering", "business", "investor"),
        tags=("nvidia", "isaac", "robotics", "gpu", "chips"),
        license_policy=_LIC_PUBLIC_TECH_FEED,
        publisher_origin="blogs.nvidia.com",
    ),
    "cat-arxiv-ro": CatalogSource(
        catalog_id="cat-arxiv-ro",
        canonical_key="rss:https://rss.arxiv.org/rss/cs.RO",
        kind="horizon_rss",
        name="arXiv Robotics (cs.RO)",
        domain_pack="embodied-robotics",
        url="https://rss.arxiv.org/rss/cs.RO",
        language="en",
        perspectives=("research",),
        tags=("papers", "robotics", "embodied-ai", "manipulation"),
        license_policy=_LIC_OPEN_OSS_RELEASE,
        publisher_origin="arxiv.org",
    ),
    # ---------------- US Tech Markets, Chips & Equity Research ----------------
    "cat-ars-tech": CatalogSource(
        catalog_id="cat-ars-tech",
        canonical_key="rss:https://feeds.arstechnica.com/arstechnica/technology-lab",
        kind="horizon_rss",
        name="Ars Technica Tech Lab",
        domain_pack="tech-markets",
        url="https://feeds.arstechnica.com/arstechnica/technology-lab",
        language="en",
        perspectives=("investor", "business", "engineering"),
        tags=("chips", "semiconductors", "policy", "big-tech"),
        license_policy=_LIC_PUBLIC_TECH_FEED,
        publisher_origin="arstechnica.com",
    ),
    "cat-verge-ai": CatalogSource(
        catalog_id="cat-verge-ai",
        canonical_key="rss:https://www.theverge.com/rss/ai-artificial-intelligence/index.xml",
        kind="horizon_rss",
        name="The Verge AI & Big Tech",
        domain_pack="tech-markets",
        url="https://www.theverge.com/rss/ai-artificial-intelligence/index.xml",
        language="en",
        perspectives=("investor", "business"),
        tags=("big-tech", "competitors", "regulation", "markets"),
        license_policy=_LIC_PUBLIC_TECH_FEED,
        publisher_origin="theverge.com",
    ),
    "cat-eff-policy": CatalogSource(
        catalog_id="cat-eff-policy",
        canonical_key="rss:https://www.eff.org/rss/updates.xml",
        kind="horizon_rss",
        name="EFF Tech Policy & Regulation",
        domain_pack="tech-markets",
        url="https://www.eff.org/rss/updates.xml",
        language="en",
        perspectives=("investor", "business"),
        tags=("policy", "regulation", "antitrust", "compliance"),
        license_policy=_LIC_PUBLIC_TECH_FEED,
        publisher_origin="eff.org",
    ),
    # ---------------- Commodities Intelligence & Official Reports (11 Live-Verified Public Official Sources) ----------------
    "cat-eia-tie": CatalogSource(
        catalog_id="cat-eia-tie",
        canonical_key="rss:https://www.eia.gov/rss/todayinenergy.xml",
        kind="horizon_rss",
        name="EIA Today in Energy (美国能源信息署)",
        domain_pack="commodities-fundamentals",
        url="https://www.eia.gov/rss/todayinenergy.xml",
        language="en",
        perspectives=("trader", "investor", "research", "business"),
        tags=("commodities", "energy", "crude-oil", "natural-gas", "eia", "supply-demand"),
        license_policy=_LIC_US_GOV_PUBLIC_DOMAIN,
        fetch_interval_minutes=60,
        publisher_origin="eia.gov",
    ),
    "cat-eia-press": CatalogSource(
        catalog_id="cat-eia-press",
        canonical_key="rss:https://www.eia.gov/rss/press_rss.xml",
        kind="horizon_rss",
        name="EIA Official Press Releases (库存与短期展望)",
        domain_pack="commodities-fundamentals",
        url="https://www.eia.gov/rss/press_rss.xml",
        language="en",
        perspectives=("trader", "investor", "research"),
        tags=("commodities", "energy", "crude-oil", "inventory", "steo", "eia"),
        license_policy=_LIC_US_GOV_PUBLIC_DOMAIN,
        fetch_interval_minutes=60,
        publisher_origin="eia.gov",
    ),
    "cat-eia-gasdiesel": CatalogSource(
        catalog_id="cat-eia-gasdiesel",
        canonical_key="rss:https://www.eia.gov/petroleum/gasdiesel/includes/gas_diesel_rss.xml",
        kind="horizon_rss",
        name="EIA Gasoline & Diesel Fuel Update (成品油周报)",
        domain_pack="commodities-fundamentals",
        url="https://www.eia.gov/petroleum/gasdiesel/includes/gas_diesel_rss.xml",
        language="en",
        perspectives=("trader", "investor", "business"),
        tags=("commodities", "energy", "refined-products", "diesel", "gasoline", "eia"),
        license_policy=_LIC_US_GOV_PUBLIC_DOMAIN,
        fetch_interval_minutes=120,
        publisher_origin="eia.gov",
    ),
    "cat-fed-monetary": CatalogSource(
        catalog_id="cat-fed-monetary",
        canonical_key="rss:https://www.federalreserve.gov/feeds/press_monetary.xml",
        kind="horizon_rss",
        name="Federal Reserve Monetary Policy (美联储货币政策)",
        domain_pack="commodities-fundamentals",
        url="https://www.federalreserve.gov/feeds/press_monetary.xml",
        language="en",
        perspectives=("trader", "investor", "research"),
        tags=("commodities", "macro", "rates", "gold", "precious-metals", "fed", "fomc"),
        license_policy=_LIC_US_GOV_PUBLIC_DOMAIN,
        fetch_interval_minutes=60,
        publisher_origin="federalreserve.gov",
    ),
    "cat-fed-press": CatalogSource(
        catalog_id="cat-fed-press",
        canonical_key="rss:https://www.federalreserve.gov/feeds/press_all.xml",
        kind="horizon_rss",
        name="Federal Reserve Official Releases (美联储全量公告)",
        domain_pack="commodities-fundamentals",
        url="https://www.federalreserve.gov/feeds/press_all.xml",
        language="en",
        perspectives=("trader", "investor", "business"),
        tags=("commodities", "macro", "liquidity", "usd", "gold", "fed"),
        license_policy=_LIC_US_GOV_PUBLIC_DOMAIN,
        fetch_interval_minutes=60,
        publisher_origin="federalreserve.gov",
    ),
    "cat-bls-latest": CatalogSource(
        catalog_id="cat-bls-latest",
        canonical_key="rss:https://www.bls.gov/feed/bls_latest.rss",
        kind="horizon_rss",
        name="U.S. BLS Major Indicators (CPI / PPI / 就业)",
        domain_pack="commodities-fundamentals",
        url="https://www.bls.gov/feed/bls_latest.rss",
        language="en",
        perspectives=("trader", "investor", "research"),
        tags=("commodities", "macro", "cpi", "ppi", "inflation", "gold", "rates"),
        license_policy=_LIC_US_GOV_PUBLIC_DOMAIN,
        fetch_interval_minutes=60,
        publisher_origin="bls.gov",
    ),
    "cat-cftc-press": CatalogSource(
        catalog_id="cat-cftc-press",
        canonical_key="rss:https://www.cftc.gov/RSS/RSSGP/rssgp.xml",
        kind="horizon_rss",
        name="CFTC Official Press Releases (美国期货监管与市场结构)",
        domain_pack="commodities-fundamentals",
        url="https://www.cftc.gov/RSS/RSSGP/rssgp.xml",
        language="en",
        perspectives=("trader", "investor", "business"),
        tags=("commodities", "futures", "cftc", "cot", "regulation", "energy", "gold"),
        license_policy=_LIC_US_GOV_PUBLIC_DOMAIN,
        fetch_interval_minutes=90,
        publisher_origin="cftc.gov",
    ),
    "cat-ecb-press": CatalogSource(
        catalog_id="cat-ecb-press",
        canonical_key="rss:https://www.ecb.europa.eu/rss/press.html",
        kind="horizon_rss",
        name="ECB Official Press Releases (欧洲央行公告)",
        domain_pack="commodities-fundamentals",
        url="https://www.ecb.europa.eu/rss/press.html",
        language="en",
        perspectives=("trader", "investor", "research"),
        tags=("commodities", "macro", "ecb", "rates", "eur", "gold", "precious-metals"),
        license_policy=_LIC_CENTRAL_BANK_OPEN,
        fetch_interval_minutes=90,
        publisher_origin="ecb.europa.eu",
    ),
    "cat-bis-speeches": CatalogSource(
        catalog_id="cat-bis-speeches",
        canonical_key="rss:https://www.bis.org/doclist/cbspeeches.rss",
        kind="horizon_rss",
        name="BIS Central Bank Speeches (国际清算银行央行讲话)",
        domain_pack="commodities-fundamentals",
        url="https://www.bis.org/doclist/cbspeeches.rss",
        language="en",
        perspectives=("trader", "investor", "research"),
        tags=("commodities", "macro", "central-bank", "gold", "rates", "inflation"),
        license_policy=_LIC_CENTRAL_BANK_OPEN,
        fetch_interval_minutes=120,
        publisher_origin="bis.org",
    ),
    "cat-usda-press": CatalogSource(
        catalog_id="cat-usda-press",
        canonical_key="rss:https://www.usda.gov/rss/latest-releases.xml",
        kind="horizon_rss",
        name="USDA Official News Releases (美国农业部官方发布)",
        domain_pack="commodities-fundamentals",
        url="https://www.usda.gov/rss/latest-releases.xml",
        language="en",
        perspectives=("trader", "investor", "research"),
        tags=("commodities", "agriculture", "grains", "soybeans", "corn", "usda"),
        license_policy=_LIC_US_GOV_PUBLIC_DOMAIN,
        fetch_interval_minutes=90,
        publisher_origin="usda.gov",
    ),
    "cat-usgs-news": CatalogSource(
        catalog_id="cat-usgs-news",
        canonical_key="rss:https://www.usgs.gov/news/national-news-release/feed",
        kind="horizon_rss",
        name="USGS Minerals & Energy News (美国地质调查局矿产报告)",
        domain_pack="commodities-fundamentals",
        url="https://www.usgs.gov/news/national-news-release/feed",
        language="en",
        perspectives=("trader", "investor", "research"),
        tags=("commodities", "minerals", "metals", "copper", "lithium", "supply", "usgs"),
        license_policy=_LIC_US_GOV_PUBLIC_DOMAIN,
        fetch_interval_minutes=180,
        publisher_origin="usgs.gov",
    ),
}


STARTER_PACKS: dict[str, StarterPack] = {
    "commodities-fundamentals": StarterPack(
        pack_id="commodities-fundamentals",
        version="1.0",
        name_zh="大宗商品情报与官方报告跟踪",
        name_en="Commodities Intelligence & Official Reports",
        tagline_zh="追踪全球官方能源报告、央行利率与通胀锚、期货监管及矿产/农业一手发布，生成严格时间窗日报与周报",
        example_intent_zh="我想追踪原油、天然气与黄金宏观驱动相关的官方能源报告、美联储/欧央行利率政策、通胀数据与期货市场监管变化，不要营销号和喊单",
        domain_keywords=(
            "大宗商品", "商品", "原油", "石油", "天然气", "成品油", "黄金", "白银", "贵金属",
            "铜", "有色", "黑色", "铁矿", "农产品", "大豆", "玉米", "基本面", "期货", "库存",
            "供需", "eia", "cftc", "usda", "opec", "commodity", "commodities", "crude", "oil", "gold",
        ),
        default_perspective="trader",
        report_template_id="commodity_intel_brief",
        honest_scope_notice_zh=(
            "当前覆盖全球官方能源、央行与监管一手报告及政策催化追踪；结构化库存、持仓、现货/期货基差与供需平衡表将在下阶段接入，"
            "报告不编造行情报价、市场预期差或个性化买卖指令，仅供内部研究参考。"
        ),
        context_profile_hints={
            "role_title": "例：大宗商品交易员 / 宏观期货投研 / 产业套保负责人",
            "focus_entities": "例：WTI, Brent, 天然气, COMEX 黄金, 美联储利率, EIA 原油库存, 铜矿供给",
            "current_projects": "例：当前主要交易原油与黄金波段，需要每日跟踪官方供应报告与利率/通胀宏观催化",
            "current_goals": "例：识别能源库存与政策拐点、监控央行表态对贵金属实际利率的影响、沉淀每周基本面复盘",
            "constraints_or_risks": "例：严禁编造报价或未经证实的传闻，只看有明确出处的官方报告与硬事件",
        },
        default_topics=(
            {
                "topic_id": "energy-supply-demand",
                "name": "能源供需与 EIA 官方报告",
                "keywords": ["crude", "oil", "petroleum", "natural gas", "LNG", "refinery", "gasoline", "diesel", "EIA", "inventory", "stocks", "原油", "天然气", "库存"],
                "weight": 1.7,
            },
            {
                "topic_id": "macro-rates-gold",
                "name": "贵金属宏观与央行利率驱动",
                "keywords": ["Federal Reserve", "FOMC", "ECB", "BIS", "interest rate", "inflation", "CPI", "PPI", "monetary policy", "yield", "gold", "silver", "利率", "通胀", "黄金"],
                "weight": 1.65,
            },
            {
                "topic_id": "futures-policy-structure",
                "name": "期货监管、持仓规则与市场结构",
                "keywords": ["CFTC", "futures", "derivatives", "Commitments of Traders", "position", "margin", "exchange", "tariff", "sanction", "期货", "监管", "关税"],
                "weight": 1.45,
            },
        ),
        default_anti_noise=("喊单", "稳赚", "带单", "开户广告", "荐股", "内幕消息"),
        hunter_seeds=(),
        facets=(
            DomainFacetSpec(
                facet_id="sectors",
                label_zh="关注大宗品类（决定订阅信源与权重）",
                label_en="Commodity Sectors",
                multi_select=True,
                default_option_ids=("energy", "precious-metals-macro"),
                options=(
                    FacetOptionSpec(
                        option_id="energy",
                        label_zh="能源 · 原油 / 天然气 / 成品油",
                        label_en="Energy (Crude / NatGas / Refined)",
                        coverage_status="live_ready",
                        coverage_note_zh="已接入 EIA Today in Energy / Press / 成品油周度更新 + CFTC 官方源",
                        catalog_source_ids=("cat-eia-tie", "cat-eia-press", "cat-eia-gasdiesel", "cat-cftc-press"),
                        extra_keywords=("WTI", "Brent", "crude oil", "natural gas", "EIA", "refinery", "OPEC", "distillate"),
                    ),
                    FacetOptionSpec(
                        option_id="precious-metals-macro",
                        label_zh="贵金属宏观与央行驱动（Fed / BLS / ECB / BIS）",
                        label_en="Precious Metals Macro & Central Banks",
                        coverage_status="macro_ready",
                        coverage_note_zh="已覆盖美联储/欧央行/BIS 利率与 BLS 通胀官方源；直接现货/期货报价与持仓表将在下阶段接入",
                        catalog_source_ids=("cat-fed-monetary", "cat-fed-press", "cat-bls-latest", "cat-ecb-press", "cat-bis-speeches", "cat-cftc-press"),
                        extra_keywords=("gold", "silver", "FOMC", "CPI", "PPI", "real yield", "central bank", "Fed", "ECB"),
                    ),
                    FacetOptionSpec(
                        option_id="agri-minerals",
                        label_zh="农产品与关键矿产官方公告（USDA / USGS）",
                        label_en="Agriculture & Critical Minerals",
                        coverage_status="limited",
                        coverage_note_zh="覆盖 USDA 与 USGS 官方发布，可搭配自有行业 RSS 补充细分品种",
                        catalog_source_ids=("cat-usda-press", "cat-usgs-news"),
                        extra_keywords=("USDA", "soybeans", "corn", "wheat", "USGS", "critical minerals", "copper", "lithium"),
                        extra_topics=(
                            {
                                "topic_id": "agri-minerals-official",
                                "name": "农产品与关键矿产供给报告",
                                "keywords": ["USDA", "grain", "soybeans", "corn", "wheat", "USGS", "minerals", "copper", "lithium", "mining", "农产品", "矿产"],
                                "weight": 1.55,
                            },
                        ),
                    ),
                    FacetOptionSpec(
                        option_id="base-ferrous-cn",
                        label_zh="有色 / 黑色系与国内仓单（下阶段结构化接入）",
                        label_en="Base & Ferrous Metals / CN Receipts (Phase 2A)",
                        coverage_status="coming_soon",
                        coverage_note_zh="结构化 LME/上期所仓单与国内钢矿指标将在 Phase 2A 上线；当前可先粘贴自有合规 RSS",
                        catalog_source_ids=("cat-usgs-news",),
                        extra_keywords=("copper", "aluminum", "iron ore", "steel", "SHFE", "LME", "铜", "铁矿石", "螺纹钢"),
                    ),
                ),
            ),
            DomainFacetSpec(
                facet_id="horizon",
                label_zh="主要交易/研究周期",
                label_en="Trading & Research Horizon",
                multi_select=False,
                default_option_ids=("swing",),
                options=(
                    FacetOptionSpec(
                        option_id="catalyst",
                        label_zh="短线事件催化（24–48h 政策与供应冲击）",
                        label_en="Short-Term Catalysts (24-48h)",
                        coverage_status="live_ready",
                        extra_keywords=("disruption", "outage", "sanction", "emergency", "statement", "surprise"),
                    ),
                    FacetOptionSpec(
                        option_id="swing",
                        label_zh="1–4 周波段（供需报告与宏观预期变化）",
                        label_en="1-4 Week Swing Fundamentals",
                        coverage_status="live_ready",
                        extra_keywords=("outlook", "inventory", "stocks", "supply", "demand", "export", "production"),
                    ),
                    FacetOptionSpec(
                        option_id="macro_trend",
                        label_zh="中长线宏观周期（利率 / 通胀 / 产能资本开支）",
                        label_en="Medium/Long-Term Macro Cycle",
                        coverage_status="live_ready",
                        extra_keywords=("capacity", "investment", "policy rate", "inflation", "structural", "forecast"),
                    ),
                ),
            ),
            DomainFacetSpec(
                facet_id="market_focus",
                label_zh="市场关注侧重",
                label_en="Market Focus",
                multi_select=False,
                default_option_ids=("global",),
                options=(
                    FacetOptionSpec(
                        option_id="global",
                        label_zh="全球外盘基准（WTI / Brent / COMEX / 宏观）",
                        label_en="Global Benchmarks",
                        coverage_status="live_ready",
                    ),
                    FacetOptionSpec(
                        option_id="cross_market",
                        label_zh="内外盘联动视角（全球基准 + 关税/贸易传导）",
                        label_en="Cross-Market & Trade Transmission",
                        coverage_status="live_ready",
                        extra_keywords=("China", "Asia", "import", "export", "tariff", "trade", "shipping"),
                    ),
                ),
            ),
        ),
    ),
    "ai-frontier": StarterPack(
        pack_id="ai-frontier",
        version="1.0",
        name_zh="AI 最前沿与 Coding Agent",
        name_en="Frontier AI & Coding Agents",
        tagline_zh="追踪前沿实验室新模型、Agent/MCP 工程、开源推理与 API 定价异动",
        example_intent_zh="我想追 AI 最前沿的新模型发布、Coding Agent/MCP 开源工程和大厂 API 定价变化，不要入门教程和营销号",
        domain_keywords=("ai", "llm", "大模型", "人工智能", "agent", "mcp", "codex", "claude", "openai", "deepseek", "前沿", "模型", "推理", "视频生成"),
        default_perspective="engineering",
        report_template_id="general_intel_brief",
        honest_scope_notice_zh="覆盖前沿 AI 实验室官方博客、开源推理/Coding Agent Release 与 HuggingFace 每日论文。",
        context_profile_hints={
            "role_title": "例：AI 基础设施创业者 / Agent 工程师 / 模型研究员",
            "focus_entities": "例：OpenAI, Anthropic, DeepSeek, Claude Code, Codex, MCP, vLLM",
            "current_projects": "例：正在做多模型 API 网关与编码 Agent 工具链",
            "current_goals": "例：追踪前沿模型发版、开源推理优化与大厂 API 定价变动",
            "constraints_or_risks": "例：排除基础教程和营销软文，重视一手 Release 与基准实测",
        },
        default_topics=(
            {"topic_id": "frontier-labs", "name": "前沿实验室与新模型", "keywords": ["OpenAI", "Anthropic", "Claude", "Gemini", "DeepSeek", "Qwen", "GPT", "reasoning", "大模型"], "weight": 1.6},
            {"topic_id": "agent-harness", "name": "AI Agent 与 Coding Harness", "keywords": ["AI agent", "coding agent", "Claude Code", "Codex", "MCP", "harness", "tool use", "SWE-bench"], "weight": 1.7},
            {"topic_id": "open-inference", "name": "开源模型与推理引擎", "keywords": ["open source", "vLLM", "SGLang", "HuggingFace", "weights", "quantization", "开源"], "weight": 1.4},
            {"topic_id": "pricing-policy", "name": "定价、限额与政策异动", "keywords": ["pricing", "price cut", "API price", "rate limit", "deprecation", "AI Act", "降价", "调价"], "weight": 1.5},
        ),
        default_anti_noise=("零基础入门", "保姆级教程", "标题党", "震惊", "手把手教你安装"),
        hunter_seeds=(
            ("github", "AI coding agent MCP harness"),
            ("hn_algolia", "OpenAI Anthropic DeepSeek model release"),
            ("github", "LLM inference engine open weights"),
        ),
        facets=(
            DomainFacetSpec(
                facet_id="focus_tracks",
                label_zh="重点子方向",
                label_en="AI Focus Tracks",
                multi_select=True,
                default_option_ids=("frontier-models", "coding-agents"),
                options=(
                    FacetOptionSpec(
                        option_id="frontier-models",
                        label_zh="前沿基础模型（OpenAI / Google / Qwen）",
                        label_en="Frontier Models",
                        coverage_status="live_ready",
                        catalog_source_ids=("cat-openai-news", "cat-google-ai", "cat-deepmind", "cat-qwen-blog"),
                    ),
                    FacetOptionSpec(
                        option_id="coding-agents",
                        label_zh="Coding Agent 与 Harness 工程",
                        label_en="Coding Agents & Harness",
                        coverage_status="live_ready",
                        catalog_source_ids=("cat-claude-code", "cat-openai-codex", "cat-simon-willison"),
                    ),
                    FacetOptionSpec(
                        option_id="open-inference",
                        label_zh="开源推理与论文前沿",
                        label_en="Open Inference & Papers",
                        coverage_status="live_ready",
                        catalog_source_ids=("cat-vllm", "cat-hf-papers", "cat-anthropic-status"),
                    ),
                ),
            ),
        ),
    ),
    "indie-saas": StarterPack(
        pack_id="indie-saas",
        version="1.0",
        name_zh="出海独立开发与 AI SaaS",
        name_en="Global Indie SaaS & Growth",
        tagline_zh="捕捉新产品冷启动、商业模式变现、海外支付基础设施与竞品动态",
        example_intent_zh="我做海外独立开发和 AI SaaS，想追踪高增长新产品、订阅变现案例、Stripe/Cloudflare 能力更新和竞品定价",
        domain_keywords=("saas", "出海", "独立开发", "indie", "创业", "变现", "产品", "增长", "stripe", "product hunt", "arr", "startup"),
        default_perspective="business",
        report_template_id="general_intel_brief",
        honest_scope_notice_zh="覆盖 Product Hunt、TechCrunch AI、Hacker News 及 Stripe/Cloudflare 官方工程与商业博客。",
        default_topics=(
            {"topic_id": "saas-launches", "name": "新产品发布与爆款案例", "keywords": ["Product Hunt", "launch", "SaaS", "indie", "micro-SaaS", "AI product", "出海"], "weight": 1.6},
            {"topic_id": "monetization", "name": "商业模式与订阅变现", "keywords": ["ARR", "MRR", "pricing", "monetization", "subscription", "Stripe", "unit economics", "变现"], "weight": 1.6},
            {"topic_id": "global-infra", "name": "出海技术栈与云基础设施", "keywords": ["Cloudflare", "Vercel", "edge", "Postgres", "auth", "billing", "payments"], "weight": 1.3},
            {"topic_id": "startup-funding", "name": "创投融资与细分机会", "keywords": ["YC", "Series A", "seed round", "acquisition", "bootstrapped", "融资"], "weight": 1.2},
        ),
        default_anti_noise=("融资通稿水文", "招聘广告", "纯鸡汤"),
        hunter_seeds=(
            ("hn_algolia", "bootstrapped SaaS ARR launch"),
            ("github", "open source SaaS starter billing multi-tenant"),
        ),
    ),
    "embodied-robotics": StarterPack(
        pack_id="embodied-robotics",
        version="1.0",
        name_zh="具身智能、机器人与硬科技",
        name_en="Embodied AI & Robotics",
        tagline_zh="聚焦 VLA 模型、人形机器人硬件、仿真平台、开源控制框架与传感器进展",
        example_intent_zh="我关注具身智能、人形机器人、VLA 开源框架（如 LeRobot）以及 NVIDIA Isaac 仿真与硬件量产进展",
        domain_keywords=("机器人", "具身", "embodied", "robotics", "vla", "lerobot", "人形", "isaac", "硬科技", "传感器", "机械臂"),
        default_perspective="research",
        report_template_id="general_intel_brief",
        honest_scope_notice_zh="覆盖 HuggingFace LeRobot、IEEE Spectrum Robotics、NVIDIA 官方博客与 arXiv cs.RO。",
        default_topics=(
            {"topic_id": "vla-models", "name": "VLA 与具身基础模型", "keywords": ["VLA", "embodied AI", "LeRobot", "visuomotor", "world model", "manipulation", "具身智能"], "weight": 1.7},
            {"topic_id": "humanoid-hardware", "name": "人形机器人与硬件量产", "keywords": ["humanoid", "actuator", "dexterous hand", "Unitree", "Figure", "Optimus", "人形机器人"], "weight": 1.6},
            {"topic_id": "sim-infra", "name": "物理仿真与端侧算力", "keywords": ["NVIDIA Isaac", "MuJoCo", "sim-to-real", "Jetson", "ROS", "仿真"], "weight": 1.4},
        ),
        default_anti_noise=("科幻电影", "玩具评测"),
        hunter_seeds=(
            ("github", "embodied AI robotics VLA lerobot"),
            ("hn_algolia", "humanoid robot open source manipulation"),
        ),
    ),
    "tech-markets": StarterPack(
        pack_id="tech-markets",
        version="1.0",
        name_zh="美股科技、芯片与行业投研",
        name_en="US Tech, Chips & Equity Research",
        tagline_zh="跟踪 GPU/算力供应链、大厂资本开支、反垄断合规与估值催化剂",
        example_intent_zh="我做美股科技与半导体投研，关注 NVIDIA/TSMC 算力供应链、云计算 CapEx、反垄断监管和核心大厂财报催化剂",
        domain_keywords=("美股", "投资", "投研", "芯片", "半导体", "算力", "nvidia", "tsmc", "股票", "财报", "capex", "反垄断", "金融"),
        default_perspective="investor",
        report_template_id="general_intel_brief",
        honest_scope_notice_zh="覆盖科技政策/反垄断与行业一手报道，不构成证券投资建议。",
        default_topics=(
            {"topic_id": "chips-supply", "name": "算力芯片与半导体供应链", "keywords": ["NVIDIA", "TSMC", "HBM", "Blackwell", "ASIC", "semiconductor", "GPU", "芯片", "算力"], "weight": 1.7},
            {"topic_id": "bigtech-capex", "name": "科技巨头资本开支与商业化", "keywords": ["CapEx", "cloud revenue", "earnings", "Microsoft", "Meta", "Alphabet", "Amazon", "财报"], "weight": 1.6},
            {"topic_id": "tech-regulation", "name": "出口管制与反垄断监管", "keywords": ["export control", "antitrust", "DOJ", "FTC", "EU AI Act", "tariff", "出口管制", "监管"], "weight": 1.4},
        ),
        default_anti_noise=("币圈喊单", "荐股广告", "日内短线口水"),
        hunter_seeds=(
            ("hn_algolia", "semiconductor GPU AI infrastructure CapEx"),
            ("hn_algolia", "antitrust export control chip supply"),
        ),
    ),
}


def validate_and_resolve_pack_facets(
    pack_id: str,
    selected_facets: dict[str, list[str]] | None,
) -> tuple[dict[str, list[str]], list[FacetOptionSpec]]:
    """Strictly validate user-selected domain facets against the pack's schema and return matched option specs."""
    pack = STARTER_PACKS.get(pack_id)
    raw = selected_facets or {}
    if pack is None or not pack.facets:
        if raw:
            raise ValueError(f"Domain pack {pack_id!r} does not declare selectable facets")
        return {}, []

    facets_by_id = {f.facet_id: f for f in pack.facets}
    for fid in raw:
        if fid not in facets_by_id:
            raise ValueError(f"Unknown facet_id {fid!r} for domain pack {pack_id!r}")

    resolved_map: dict[str, list[str]] = {}
    resolved_options: list[FacetOptionSpec] = []

    for fspec in pack.facets:
        opts_by_id = {o.option_id: o for o in fspec.options}
        chosen = list(raw.get(fspec.facet_id) or [])
        if not chosen:
            chosen = list(fspec.default_option_ids)
        if not fspec.multi_select and len(chosen) > 1:
            raise ValueError(f"Facet {fspec.facet_id!r} allows at most one option")
        clean_ids: list[str] = []
        for oid in chosen:
            if oid not in opts_by_id:
                raise ValueError(f"Unknown option_id {oid!r} for facet {fspec.facet_id!r}")
            if oid not in clean_ids:
                clean_ids.append(oid)
                resolved_options.append(opts_by_id[oid])
        if clean_ids:
            resolved_map[fspec.facet_id] = clean_ids

    return resolved_map, resolved_options


def list_starter_packs_public() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for p in STARTER_PACKS.values():
        out.append(
            {
                "pack_id": p.pack_id,
                "version": p.version,
                "name_zh": p.name_zh,
                "name_en": p.name_en,
                "tagline_zh": p.tagline_zh,
                "example_intent_zh": p.example_intent_zh,
                "default_perspective": p.default_perspective,
                "report_template_id": p.report_template_id,
                "honest_scope_notice_zh": p.honest_scope_notice_zh,
                "context_profile_hints": dict(p.context_profile_hints),
                "source_count": sum(1 for s in CATALOG_SOURCES.values() if s.domain_pack == p.pack_id),
                "sample_topics": [t["name"] for t in p.default_topics],
                "facets": [
                    {
                        "facet_id": f.facet_id,
                        "label_zh": f.label_zh,
                        "label_en": f.label_en,
                        "multi_select": f.multi_select,
                        "default_option_ids": list(f.default_option_ids),
                        "options": [
                            {
                                "option_id": o.option_id,
                                "label_zh": o.label_zh,
                                "label_en": o.label_en,
                                "coverage_status": o.coverage_status,
                                "coverage_note_zh": o.coverage_note_zh,
                                "source_count": len(o.catalog_source_ids),
                            }
                            for o in f.options
                        ],
                    }
                    for f in p.facets
                ],
            }
        )
    return out


def seed_catalog_into_store(store: MultiTenantStore) -> int:
    """Idempotently populate Layer-1 `canonical_sources` from the vetted, license-audited catalog."""
    count = 0
    for src in CATALOG_SOURCES.values():
        store.upsert_canonical_source(
            canonical_source_id=src.catalog_id,
            canonical_key=src.canonical_key,
            catalog_id=src.catalog_id,
            kind=src.kind,
            name=src.name,
            url=src.url,
            repo=src.repo,
            channel=src.channel,
            domain_pack=src.domain_pack,
            tags=list(src.tags),
            is_public_catalog=True,
            is_public_showcase=src.is_public_showcase,
            license_class=src.license_policy.license_class,
            license_policy=src.license_policy.model_dump(mode="json"),
            fetch_interval_minutes=src.fetch_interval_minutes,
        )
        count += 1
    return count


def seed_public_showcase_samples(store: MultiTenantStore) -> int:
    """Ensure the read-only AI Frontier showcase has curated sample items if empty.

    Samples are explicitly tagged `source_origin='sample'` and `published_at_verified=False`
    so strict-window daily/weekly briefings NEVER confuse static showcase samples with live news.
    """
    if store.list_public_showcase_items(limit=1):
        return 0
    seed_catalog_into_store(store)
    samples = [
        {
            "item_id": "showcase-ai-agent-01",
            "canonical_source_id": "cat-claude-code",
            "source_name": "Claude Code Releases",
            "source_type": "horizon_github_release",
            "title": "Claude Code Agent Harness adds structured subagent isolation & MCP policy controls",
            "url": "https://github.com/anthropics/claude-code/releases",
            "summary_zh": "Claude Code 发布新版更新，强化多子代理隔离执行与 MCP 工具权限细粒度策略控制，降低长程编码任务上下文污染。",
            "summary_en": "Claude Code adds subagent isolation and fine-grained MCP tool permission policies for long-horizon coding tasks.",
            "entities": ["Anthropic", "Claude Code", "MCP", "Coding Agent"],
            "tags": ["coding-agent", "anthropic", "harness", "ai-frontier"],
            "is_public_showcase": True,
        },
        {
            "item_id": "showcase-ai-infer-02",
            "canonical_source_id": "cat-vllm",
            "source_name": "vLLM 推理引擎 Releases",
            "source_type": "horizon_github_release",
            "title": "vLLM introduces disaggregated prefill-decode KV cache routing for MoE frontier models",
            "url": "https://github.com/vllm-project/vllm/releases",
            "summary_zh": "vLLM 推出面向 MoE 前沿大模型的预填充与解码分离式 KV Cache 路由，显著提升高并发推理吞吐并降低首字延迟。",
            "summary_en": "vLLM adds disaggregated prefill-decode KV cache routing for MoE models to cut TTFT under concurrency.",
            "entities": ["vLLM", "MoE", "KV Cache", "Inference"],
            "tags": ["inference", "open-source", "llm", "ai-frontier"],
            "is_public_showcase": True,
        },
        {
            "item_id": "showcase-ai-lab-03",
            "canonical_source_id": "cat-openai-news",
            "source_name": "OpenAI News",
            "source_type": "horizon_rss",
            "title": "OpenAI updates Responses API prompt caching and structured tool-calling pricing tiers",
            "url": "https://openai.com/news/",
            "summary_zh": "OpenAI 调整 Responses API 提示词缓存命中折扣与结构化工具调用计费阶梯，多轮 Agent 调用成本进一步下探。",
            "summary_en": "OpenAI updates Responses API prompt caching discounts and structured tool-calling pricing tiers.",
            "entities": ["OpenAI", "Responses API", "Pricing"],
            "tags": ["frontier-labs", "openai", "pricing", "ai-frontier"],
            "is_public_showcase": True,
        },
        {
            "item_id": "showcase-saas-01",
            "canonical_source_id": "cat-stripe-blog",
            "source_name": "Stripe Official Blog",
            "source_type": "horizon_rss",
            "title": "Usage-based billing patterns for global AI SaaS teams scaling past $1M ARR",
            "url": "https://stripe.com/blog",
            "summary_zh": "Stripe 总结出海 AI SaaS 突破百万美元 ARR 的按量+订阅混合计费实践，解析预扣额度与成本对账模式。",
            "summary_en": "Stripe details hybrid usage-based + subscription billing architectures for global AI SaaS products.",
            "entities": ["Stripe", "AI SaaS", "Usage-based Billing", "ARR"],
            "tags": ["payments", "monetization", "saas", "indie-saas"],
            "is_public_showcase": False,
        },
        {
            "item_id": "showcase-saas-02",
            "canonical_source_id": "cat-product-hunt",
            "source_name": "Product Hunt Daily",
            "source_type": "horizon_rss",
            "title": "Top Indie AI SaaS launches: automated localization and multi-tenant developer portals",
            "url": "https://www.producthunt.com/",
            "summary_zh": "Product Hunt 精选多款出海独立开发者 AI SaaS 新品，聚焦自动化本地化与多租户开发者门户冷启动打法。",
            "summary_en": "Product Hunt highlights indie AI SaaS launches focused on localization and multi-tenant developer portals.",
            "entities": ["Product Hunt", "Indie SaaS", "Launch"],
            "tags": ["saas", "launch", "indie", "products"],
            "is_public_showcase": False,
        },
        {
            "item_id": "showcase-robotics-01",
            "canonical_source_id": "cat-hf-lerobot",
            "source_name": "HuggingFace LeRobot Releases",
            "source_type": "horizon_github_release",
            "title": "LeRobot adds open-source VLA policy checkpoints and real-time bimanual teleoperation",
            "url": "https://github.com/huggingface/lerobot/releases",
            "summary_zh": "HuggingFace LeRobot 发布新版开源 VLA 策略权重与双臂遥操作工具链，大幅降低具身智能实机微调门槛。",
            "summary_en": "LeRobot ships open-source VLA policy checkpoints and bimanual teleoperation tooling.",
            "entities": ["LeRobot", "VLA", "Embodied AI", "HuggingFace"],
            "tags": ["robotics", "embodied-ai", "open-source", "vla"],
            "is_public_showcase": False,
        },
    ]
    for item in samples:
        store.upsert_global_item(
            **item,
            source_origin="sample",
            published_at_status="legacy_unverified",
            published_at_verified=False,
        )
    return len(samples)


def infer_domain_pack(intent_text: str, explicit_pack_id: str = "") -> str:
    if explicit_pack_id and explicit_pack_id in STARTER_PACKS:
        return explicit_pack_id
    low = (intent_text or "").lower()
    if not low.strip():
        return "ai-frontier"
    best_pack = ""
    best_hits = 0
    for pack_id, pack in STARTER_PACKS.items():
        hits = sum(1 for kw in pack.domain_keywords if kw in low)
        if hits > best_hits:
            best_hits = hits
            best_pack = pack_id
    return best_pack if best_hits > 0 else "custom"


def match_catalog_sources(
    *,
    domain_pack: str,
    intent_text: str,
    perspective: str,
    language_pref: str,
    facet_source_ids: list[str] | None = None,
    max_sources: int = 12,
) -> list[CatalogSource]:
    """Deterministically rank vetted, ingest-licensed catalog sources matching pack, facets, intent, and preferences."""
    low = (intent_text or "").lower()
    facet_set = {s for s in (facet_source_ids or []) if s in CATALOG_SOURCES}
    scored: list[tuple[float, CatalogSource]] = []
    for src in CATALOG_SOURCES.values():
        if not check_source_license(src.license_policy, "ingest"):
            continue
        score = 0.0
        if src.catalog_id in facet_set:
            score += 6.0
        elif domain_pack != "custom" and src.domain_pack == domain_pack:
            # When the user explicitly selected facet-bound sources, only pull non-facet pack sources
            # if their tags/name actually match the user's custom intent text.
            score += 0.5 if facet_set else 4.0
        if perspective in src.perspectives:
            score += 1.2 if (not facet_set or src.catalog_id in facet_set) else 0.4
        if language_pref == "zh_only" and src.language != "zh":
            score -= 3.5
        elif language_pref == "en_only" and src.language != "en":
            score -= 3.5
        for tag in src.tags:
            if tag.lower() in low:
                score += 1.5
        if any(tok in low for tok in src.name.lower().split() if len(tok) >= 3):
            score += 1.5
        if score >= 2.0:
            scored.append((score, src))
    scored.sort(key=lambda pair: (-pair[0], pair[1].catalog_id))
    return [s for _, s in scored[:max_sources]]
