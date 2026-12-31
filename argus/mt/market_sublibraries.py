"""Curated Multi-Sublibrary Presets & Builder for Domestic China Futures / Commodities Radars.

Allows a single user to spin up multiple independent logical sub-libraries (radars) under
`commodities-fundamentals` (e.g., Precious Metals & Macro, Base & New Energy Metals,
Ferrous & Energy/Chemicals, Agri & Oils, Financial Futures, Full 63-Variety Master Ranking,
or any custom NL-described focus) — sharing one physical DB and one Layer-1 quote pool while
keeping per-sublibrary symbols, MA/weights, news sources, report archives, and delivery groups
100% isolated.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .market_data import (
    ALL_DOMESTIC_SYMBOLS,
    CN_FUTURES_CATALOG,
    CN_FUTURES_SECTORS,
    DEFAULT_14_SYMBOLS,
    validate_and_normalize_symbols,
)
from .market_intent import parse_market_config_intent
from .models import (
    CommoditiesSublibraryCreateRequest,
    MarketConfigUpdateRequest,
    OnboardingDraftRequest,
)


@dataclass(frozen=True, slots=True)
class CommoditiesSublibraryPreset:
    preset_id: str
    name_zh: str
    tagline_zh: str
    scope: str  # "all_domestic" | "watchlist_14" | "custom"
    sectors: tuple[str, ...]
    ma_window: int
    short_weight: float
    medium_weight: float
    long_weight: float
    horizon_facet: str
    sector_facets: tuple[str, ...]
    market_focus: str
    intent_seed_zh: str

    def resolved_symbols(self) -> list[str]:
        if self.scope == "all_domestic":
            return list(ALL_DOMESTIC_SYMBOLS)
        if self.scope == "watchlist_14":
            return list(DEFAULT_14_SYMBOLS)
        sec_set = set(self.sectors)
        return [s for s in ALL_DOMESTIC_SYMBOLS if CN_FUTURES_CATALOG[s].sector in sec_set]


COMMODITIES_SUBLIBRARY_PRESETS: dict[str, CommoditiesSublibraryPreset] = {
    "all-domestic-master": CommoditiesSublibraryPreset(
        preset_id="all-domestic-master",
        name_zh="全市场 63 品种强弱总榜",
        tagline_zh="覆盖 10 大板块 / 63 个内盘主力品种的短中长多空强弱排名 + 核心 14 品种趋势热度",
        scope="all_domestic",
        sectors=tuple(CN_FUTURES_SECTORS.keys()),
        ma_window=20,
        short_weight=0.25,
        medium_weight=0.45,
        long_weight=0.30,
        horizon_facet="swing",
        sector_facets=("energy", "precious-metals-macro", "agri-minerals"),
        market_focus="cross_market",
        intent_seed_zh="跟踪全市场 63 个内盘期货品种与 10 大板块多空强弱、宏观与供需基本面",
    ),
    "precious-and-macro": CommoditiesSublibraryPreset(
        preset_id="precious-and-macro",
        name_zh="贵金属与宏观利率",
        tagline_zh="聚焦黄金、白银与 2/5/10/30 年期国债，叠加美联储/欧央行/CPI 官方宏观源",
        scope="custom",
        sectors=("precious_metals", "treasury_bonds"),
        ma_window=20,
        short_weight=0.20,
        medium_weight=0.50,
        long_weight=0.30,
        horizon_facet="macro_trend",
        sector_facets=("precious-metals-macro",),
        market_focus="cross_market",
        intent_seed_zh="聚焦黄金、白银、国债期货与美联储/欧央行利率及通胀宏观驱动",
    ),
    "metals-and-new-energy": CommoditiesSublibraryPreset(
        preset_id="metals-and-new-energy",
        name_zh="有色与新能源金属",
        tagline_zh="聚焦铜、铝、锌、铅、镍、锡、氧化铝 + 碳酸锂、工业硅、多晶硅供需与趋势",
        scope="custom",
        sectors=("base_metals", "new_energy"),
        ma_window=20,
        short_weight=0.25,
        medium_weight=0.45,
        long_weight=0.30,
        horizon_facet="swing",
        sector_facets=("agri-minerals", "base-ferrous-cn"),
        market_focus="cross_market",
        intent_seed_zh="聚焦铜、铝、镍、碳酸锂、工业硅、多晶硅等有色与新能源金属供需及趋势",
    ),
    "ferrous-and-energy": CommoditiesSublibraryPreset(
        preset_id="ferrous-and-energy",
        name_zh="黑色系与能源化工",
        tagline_zh="覆盖螺纹、铁矿、双焦、原油、燃料油、纯碱、玻璃、甲醇、PTA、橡胶等工业链条",
        scope="custom",
        sectors=("ferrous", "energy", "chemicals"),
        ma_window=20,
        short_weight=0.20,
        medium_weight=0.50,
        long_weight=0.30,
        horizon_facet="macro_trend",
        sector_facets=("energy", "base-ferrous-cn"),
        market_focus="cross_market",
        intent_seed_zh="聚焦黑色系钢矿煤焦、原油能源与纯碱玻璃甲醇等化工建材产业链",
    ),
    "agri-and-oils": CommoditiesSublibraryPreset(
        preset_id="agri-and-oils",
        name_zh="油脂油料与农副养殖",
        tagline_zh="覆盖棕榈油、豆油、菜油、豆粕、菜粕、玉米、生猪、鸡蛋、白糖、棉花及 USDA 公告",
        scope="custom",
        sectors=("agri_oil", "agri_softs"),
        ma_window=20,
        short_weight=0.25,
        medium_weight=0.45,
        long_weight=0.30,
        horizon_facet="swing",
        sector_facets=("agri-minerals",),
        market_focus="cross_market",
        intent_seed_zh="聚焦棕榈油、豆粕、玉米、生猪、白糖、棉花等油脂油料与农副养殖供需",
    ),
    "financial-index-bonds": CommoditiesSublibraryPreset(
        preset_id="financial-index-bonds",
        name_zh="股指与国债金融期货",
        tagline_zh="聚焦沪深300/上证50/中证500/中证1000 股指与国债期货，灵敏短中线动量配置",
        scope="custom",
        sectors=("equity_index", "treasury_bonds"),
        ma_window=10,
        short_weight=0.40,
        medium_weight=0.40,
        long_weight=0.20,
        horizon_facet="catalyst",
        sector_facets=("precious-metals-macro",),
        market_focus="cross_market",
        intent_seed_zh="聚焦沪深300、上证50、中证500、中证1000 股指期货与国债利率联动",
    ),
}


def list_commodities_sublibrary_presets_public() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for preset in COMMODITIES_SUBLIBRARY_PRESETS.values():
        syms = preset.resolved_symbols()
        out.append(
            {
                "preset_id": preset.preset_id,
                "name_zh": preset.name_zh,
                "tagline_zh": preset.tagline_zh,
                "scope": preset.scope,
                "sectors": [
                    {"sector": s, "sector_zh": CN_FUTURES_SECTORS[s]}
                    for s in preset.sectors
                    if s in CN_FUTURES_SECTORS
                ],
                "symbol_count": len(syms),
                "sample_symbols": [
                    f"{CN_FUTURES_CATALOG[s].name_zh}({s})" for s in syms[:8]
                ],
                "ma_window": preset.ma_window,
                "short_weight": preset.short_weight,
                "medium_weight": preset.medium_weight,
                "long_weight": preset.long_weight,
            }
        )
    return out


def _infer_facets_for_sectors(sector_ids: set[str]) -> list[str]:
    facets: list[str] = []
    if sector_ids & {"energy", "chemicals"}:
        facets.append("energy")
    if sector_ids & {"precious_metals", "treasury_bonds", "equity_index"}:
        facets.append("precious-metals-macro")
    if sector_ids & {"agri_oil", "agri_softs", "new_energy"}:
        facets.append("agri-minerals")
    if sector_ids & {"ferrous", "base_metals"}:
        facets.append("base-ferrous-cn")
    if not facets:
        facets = ["energy", "precious-metals-macro"]
    return facets


def resolve_sublibrary_creation(
    req: CommoditiesSublibraryCreateRequest,
) -> tuple[OnboardingDraftRequest, MarketConfigUpdateRequest, dict[str, Any]]:
    """Compile a 1-click sub-library request (preset OR custom NL intent OR explicit symbols)
    into validated `(OnboardingDraftRequest, MarketConfigUpdateRequest, meta)`.
    """
    preset: CommoditiesSublibraryPreset | None = None
    if req.preset_id:
        preset = COMMODITIES_SUBLIBRARY_PRESETS.get(req.preset_id.strip())
        if preset is None:
            raise ValueError(f"Unknown commodities sub-library preset_id: {req.preset_id!r}")

    parsed_nl: dict[str, Any] | None = None
    warnings: list[str] = []
    explanation_zh = ""

    if preset is not None:
        syms = preset.resolved_symbols()
        scope = preset.scope
        custom_syms = syms if scope == "custom" else None
        brief_syms = syms[:14] if scope == "custom" else list(DEFAULT_14_SYMBOLS)
        radar_name = (req.name or preset.name_zh).strip()[:80]
        intent_seed = (req.intent_text.strip() or preset.intent_seed_zh)[:500]
        selected_facets = {
            "sectors": list(preset.sector_facets),
            "horizon": [preset.horizon_facet],
            "market_focus": [preset.market_focus],
        }
        ma_win = req.ma_window if req.ma_window is not None else preset.ma_window
        sw = preset.short_weight
        mw = preset.medium_weight
        lw = preset.long_weight
        enabled_sched = bool(req.enable_daily_schedule)
        brief_top_n = 5
        explanation_zh = preset.tagline_zh
        if req.intent_text.strip():
            warnings.append(
                f"已按所选预设「{preset.name_zh}」配置监控品种与权重；你补充的自然语言说明已记录为该子库的关注备注。"
            )
    elif req.custom_symbols:
        norm_syms = validate_and_normalize_symbols(req.custom_symbols, max_count=len(CN_FUTURES_CATALOG))
        scope = "custom"
        custom_syms = norm_syms
        brief_syms = norm_syms[:20]
        sec_ids = {CN_FUTURES_CATALOG[s].sector for s in norm_syms}
        first_names = "、".join(CN_FUTURES_CATALOG[s].name_zh for s in norm_syms[:3])
        radar_name = (req.name or f"{first_names}专题子库").strip()[:80]
        intent_seed = (req.intent_text.strip() or f"自定义内盘期货专题子库：{first_names}等 {len(norm_syms)} 个品种")[:500]
        selected_facets = {
            "sectors": _infer_facets_for_sectors(sec_ids),
            "horizon": ["swing"],
            "market_focus": ["cross_market"],
        }
        ma_win = req.ma_window if req.ma_window is not None else 20
        sw, mw, lw = 0.25, 0.45, 0.30
        enabled_sched = bool(req.enable_daily_schedule)
        brief_top_n = 5
        explanation_zh = f"自定义 {len(norm_syms)} 个内盘期货品种专题子库（核心均线 MA{ma_win}）"
    elif req.intent_text.strip():
        parsed_nl = parse_market_config_intent(req.intent_text.strip())
        p_cfg = parsed_nl["proposed_config"]
        scope = str(p_cfg["scope"])
        custom_syms = list(p_cfg["custom_symbols"]) if p_cfg.get("custom_symbols") else None
        brief_syms = list(p_cfg["brief_symbols"]) if p_cfg.get("brief_symbols") else None
        matched_secs = [s["sector"] for s in (parsed_nl.get("matched_sectors") or [])]
        matched_syms = [m["symbol"] for m in (parsed_nl.get("matched_symbols") or [])]
        sec_ids = set(matched_secs) | {CN_FUTURES_CATALOG[s].sector for s in matched_syms if s in CN_FUTURES_CATALOG}
        if req.name.strip():
            radar_name = req.name.strip()[:80]
        elif matched_secs:
            sec_title = "·".join(CN_FUTURES_SECTORS[s] for s in matched_secs[:2])
            radar_name = f"{sec_title}子库"[:80]
        elif matched_syms:
            sym_title = "·".join(CN_FUTURES_CATALOG[s].name_zh for s in matched_syms[:3])
            radar_name = f"{sym_title}专题子库"[:80]
        else:
            radar_name = "内盘期货综合强弱子库"
        intent_seed = req.intent_text.strip()[:500]
        selected_facets = {
            "sectors": _infer_facets_for_sectors(sec_ids),
            "horizon": ["macro_trend" if p_cfg["medium_weight"] >= 0.5 else ("catalyst" if p_cfg["short_weight"] >= 0.4 else "swing")],
            "market_focus": ["cross_market"],
        }
        ma_win = req.ma_window if req.ma_window is not None else int(p_cfg["ma_window"])
        sw = float(p_cfg["short_weight"])
        mw = float(p_cfg["medium_weight"])
        lw = float(p_cfg["long_weight"])
        enabled_sched = bool(req.enable_daily_schedule) if req.enable_daily_schedule is not None else bool(p_cfg["enabled"])
        brief_top_n = int(p_cfg.get("include_brief_top_n", 5))
        explanation_zh = str(parsed_nl.get("explanation_zh") or "")
        warnings = list(parsed_nl.get("warnings") or [])
    else:
        raise ValueError("请提供 preset_id、custom_symbols 或 intent_text 中的至少一项")

    draft_req = OnboardingDraftRequest(
        radar_name=radar_name,
        intent_text=intent_seed,
        starter_pack_id="commodities-fundamentals",
        selected_facets=selected_facets,
        perspective="trader",
        signal_threshold="balanced",
        language_pref="global_zh",
    )
    market_cfg_req = MarketConfigUpdateRequest(
        enabled=bool(enabled_sched),
        scope=scope,  # type: ignore[arg-type]
        custom_symbols=custom_syms if scope == "custom" else None,
        brief_symbols=brief_syms,
        ma_window=ma_win,
        short_weight=sw,
        medium_weight=mw,
        long_weight=lw,
        top_n_per_direction=10,
        include_brief_top_n=brief_top_n,
        include_fundamentals=False,
        include_watchlist_14_highlight=True,
        timezone="Asia/Shanghai",
        schedule_hour=15,
        schedule_minute=30,
    )
    scope_zh = (
        "全市场 63 品种 / 10 大板块"
        if market_cfg_req.scope == "all_domestic"
        else ("核心 14 关注品种" if market_cfg_req.scope == "watchlist_14" else f"自定义 {len(market_cfg_req.custom_symbols or [])} 个品种")
    )
    sched_zh = "每日 15:30 自动生成" if market_cfg_req.enabled else "手动生成（未开启每日定时）"
    weight_zh = f"短{round(market_cfg_req.short_weight * 100)}%/中{round(market_cfg_req.medium_weight * 100)}%/长{round(market_cfg_req.long_weight * 100)}%"
    effective_explanation = (
        f"方向：{radar_name} ｜ 范围：{scope_zh} ｜ 核心均线：MA{market_cfg_req.ma_window} ｜ "
        f"周期权重：{weight_zh} ｜ 调度：{sched_zh}"
    )
    meta = {
        "preset_id": preset.preset_id if preset is not None else "",
        "warnings": warnings,
        "explanation_zh": effective_explanation,
    }
    return draft_req, market_cfg_req, meta
