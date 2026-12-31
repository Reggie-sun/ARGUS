"""Deterministic, Whitelist-Bound Natural-Language Intent Parser for Domestic China Futures.

Security & Correctness Invariants:
1. 100% deterministic & strictly whitelisted against `CN_FUTURES_CATALOG` (63 liquid domestic
   futures) and `CN_FUTURES_SECTORS` (10 canonical sectors) — zero hallucinated tickers.
2. Read-only preview only: NEVER mutates database config, NEVER creates delivery targets,
   and NEVER triggers external notifications without explicit user confirmation & verification.
3. Explicitly surfaces ambiguities, out-of-range parameters, and delivery-binding reminders
   in `warnings` so users confirm before applying.
"""

from __future__ import annotations

import re
from typing import Any

from .market_data import (
    ALL_DOMESTIC_SYMBOLS,
    CN_FUTURES_CATALOG,
    CN_FUTURES_SECTORS,
    DEFAULT_14_SYMBOLS,
)
from .models import MarketConfigUpdateRequest

# Shorthand trader aliases strictly mapped to canonical CN_FUTURES_CATALOG codes
_SYMBOL_ALIASES: dict[str, tuple[str, ...]] = {
    "股指": ("IF0", "IH0", "IC0", "IM0"),
    "沪深300": ("IF0",),
    "上证50": ("IH0",),
    "中证500": ("IC0",),
    "中证1000": ("IM0",),
    "国债": ("T0", "TF0", "TL0", "TS0"),
    "30年国债": ("TL0",),
    "10年国债": ("T0",),
    "5年国债": ("TF0",),
    "2年国债": ("TS0",),
    "沪金": ("AU0",),
    "沪银": ("AG0",),
    "沪铜": ("CU0",),
    "沪铝": ("AL0",),
    "沪锌": ("ZN0",),
    "沪铅": ("PB0",),
    "沪镍": ("NI0",),
    "沪锡": ("SN0",),
    "氧化铝": ("AO0",),
    "螺纹": ("RB0",),
    "热卷": ("HC0",),
    "铁矿": ("I0",),
    "锰硅": ("SM0",),
    "燃油": ("FU0",),
    "低硫燃油": ("LU0",),
    "棕榈": ("P0",),
    "橡胶": ("RU0",),
    "天胶": ("RU0",),
    "20号胶": ("NR0",),
    "丁二烯": ("BR0",),
    "甲醇": ("MA0",),
    "塑料": ("L0",),
    "聚丙烯": ("PP0",),
    "苯乙烯": ("EB0",),
    "乙二醇": ("EG0",),
    "短纤": ("PF0",),
    "纯苯": ("BZ0",) if "BZ0" in CN_FUTURES_CATALOG else (),
    "碳酸锂": ("LC0",),
    "工业硅": ("SI0",),
    "多晶硅": ("PS0",),
}

_SECTOR_ALIASES: dict[str, str] = {
    "贵金属": "precious_metals",
    "有色金属": "base_metals",
    "有色": "base_metals",
    "基本金属": "base_metals",
    "新能源金属": "new_energy",
    "新能源": "new_energy",
    "锂电": "new_energy",
    "黑色系": "ferrous",
    "黑色": "ferrous",
    "钢材": "ferrous",
    "能源": "energy",
    "原油系": "energy",
    "化工建材": "chemicals",
    "化工": "chemicals",
    "能化": "chemicals",
    "建材": "chemicals",
    "油脂油料": "agri_oil",
    "油脂": "agri_oil",
    "油料": "agri_oil",
    "双粕": "agri_oil",
    "农副养殖": "agri_softs",
    "农产品": "agri_softs",
    "农副": "agri_softs",
    "养殖": "agri_softs",
    "软商品": "agri_softs",
    "股指期货": "equity_index",
    "国债期货": "treasury_bonds",
    "债市": "treasury_bonds",
}

_MA_PATTERNS = (
    re.compile(r"(?<!\d)(?:MA|ma)\s*(\d+)(?!\d)"),
    re.compile(r"(?<!\d)(\d+)\s*日(?:均线|线)"),
)
_TOP_N_RE = re.compile(r"(?:前|top|TOP|推荐|精选)\s*(\d+)(?!\d)\s*(?:个|只|名|品种)?")
_ALL_MARKET_HINTS = ("全市场", "全部品种", "所有品种", "63品种", "63个品种", "板块排名", "板块强弱", "全内盘")
_WATCHLIST14_HINTS = ("核心14", "14品种", "14个品种", "默认14")
_SHORT_STYLE_HINTS = ("短线", "灵敏", "动量", "快进快出", "高频", "5日为主")
_LONG_STYLE_HINTS = ("中长线", "稳健", "波段", "一两个月", "一到两个月", "长线", "趋势跟踪")
_SCHEDULE_HINTS = ("每天", "每日", "定时", "自动", "收盘", "15:30", "盘后")
_SCHEDULE_NEGATION_RE = re.compile(
    r"(?:不要|不用|别|勿|不开启|关闭|取消|暂不|无需)\s*(?:每[天日]|定时|自动|开启|推送|自动推送|每日推送|定时推送)"
)
_GROUP_HINTS = ("飞书", "群", "机器人", "推送", "发到群", "投放到群", "群里")
_GROUP_NEGATION_RE = re.compile(
    r"(?:不要|不用|别|勿|暂不|无需|不)\s*(?:推|推送|发|发送|投放)?\s*(?:到)?\s*(?:飞书|群|群里|机器人)"
)
_EMAIL_HINTS = ("邮件", "邮箱", "email", "mail")


def parse_market_config_intent(intent_text: str) -> dict[str, Any]:
    """Deterministically compile natural-language futures demand into a validated config preview."""
    raw = (intent_text or "").strip()
    if len(raw) < 2:
        raise ValueError("请输入您的期货关注需求（至少 2 个字符）")

    lower = raw.lower()
    warnings: list[str] = []

    # 1. Match canonical sectors (longest-first with masking so e.g. "新能源金属" never falsely triggers "能源"!)
    matched_sectors: list[str] = []
    sector_scan = raw
    for kw in sorted(_SECTOR_ALIASES.keys(), key=len, reverse=True):
        if kw in sector_scan:
            sec = _SECTOR_ALIASES[kw]
            if sec not in matched_sectors:
                matched_sectors.append(sec)
            sector_scan = sector_scan.replace(kw, " ")

    # 2. Match explicit Chinese instrument names (longest-first to avoid partial overlaps)
    matched_symbols: list[str] = []
    seen_syms: set[str] = set()

    def _add_sym(sym: str) -> None:
        if sym in CN_FUTURES_CATALOG and sym not in seen_syms:
            seen_syms.add(sym)
            matched_symbols.append(sym)

    # Exact Chinese catalog names sorted by descending length
    name_entries = sorted(
        [(spec.name_zh, sym) for sym, spec in CN_FUTURES_CATALOG.items()],
        key=lambda kv: len(kv[0]),
        reverse=True,
    )
    masked_text = raw
    for name_zh, sym in name_entries:
        if name_zh and name_zh in masked_text:
            _add_sym(sym)
            masked_text = masked_text.replace(name_zh, " ")

    # Shorthand Chinese aliases on remaining unmasked text
    for alias in sorted(_SYMBOL_ALIASES.keys(), key=len, reverse=True):
        syms = _SYMBOL_ALIASES[alias]
        if syms and alias in masked_text:
            for s in syms:
                _add_sym(s)
            masked_text = masked_text.replace(alias, " ")

    # Explicit ticker codes (e.g. AU0, AG0, LC0, IF0) bounded by non-alnum
    for tok in re.findall(r"(?<![A-Za-z0-9])([A-Za-z]{1,2}0)(?![A-Za-z0-9])", raw):
        _add_sym(tok.upper())

    # Expand matched sectors into candidate symbols when user did not request all_domestic
    sector_expanded_syms: list[str] = []
    if matched_sectors:
        sec_set = set(matched_sectors)
        for sym in ALL_DOMESTIC_SYMBOLS:
            if CN_FUTURES_CATALOG[sym].sector in sec_set:
                sector_expanded_syms.append(sym)

    # 3. Determine scope & brief watchlist
    wants_all_market = any(h in raw for h in _ALL_MARKET_HINTS)
    wants_wl14 = any(h in raw for h in _WATCHLIST14_HINTS)

    custom_symbols: list[str] | None = None
    brief_symbols: list[str] | None = None
    if wants_all_market:
        scope = "all_domestic"
        if matched_symbols:
            brief_symbols = matched_symbols[:20]
    elif wants_wl14:
        scope = "watchlist_14"
        if matched_symbols:
            brief_symbols = matched_symbols[:20]
    elif matched_symbols or sector_expanded_syms:
        scope = "custom"
        combined_custom = list(dict.fromkeys(matched_symbols + sector_expanded_syms))
        custom_symbols = combined_custom
        brief_symbols = (matched_symbols or combined_custom)[:20]
    else:
        scope = "all_domestic"
        warnings.append(
            "未识别到具体的内盘期货品种或板块名称，已默认推荐「全市场 63 品种 / 10 大板块」，你可以直接确认或在下方微调。"
        )

    # 4. MA window (collect all distinct matches to surface multi-MA ambiguity clearly)
    ma_window = 20
    ma_candidates: list[int] = []
    for pat in _MA_PATTERNS:
        for m in pat.finditer(raw):
            val = int(m.group(1))
            if val not in ma_candidates:
                ma_candidates.append(val)
    if ma_candidates:
        first_ma = ma_candidates[0]
        if 5 <= first_ma <= 40:
            ma_window = first_ma
        else:
            clamped = max(5, min(40, first_ma))
            ma_window = clamped
            warnings.append(
                f"检测到 {first_ma} 日均线，核心均线支持 5–40 日（已自动调整为 MA{clamped}；60 日长周期已内置在长周期强弱评分中）。"
            )
        if len(ma_candidates) > 1:
            others = "、".join(f"MA{v}" for v in ma_candidates)
            warnings.append(f"检测到多个均线周期（{others}），已采用首个核心均线 MA{ma_window}，可在下方手动微调。")

    # 5. Short / Medium / Long horizon weights (surface conflict if both short & long hints appear!)
    has_short_hint = any(h in raw for h in _SHORT_STYLE_HINTS)
    has_long_hint = any(h in raw for h in _LONG_STYLE_HINTS)
    if has_short_hint and has_long_hint:
        short_w, med_w, long_w = 0.25, 0.45, 0.30
        weight_label = "均衡趋势（短25% / 中45% / 长30%）"
        warnings.append("同时检测到「短线/动量」与「中长线/稳健」风格描述，已先选用「均衡趋势」，请确认或在下方切换权重预设。")
    elif has_short_hint:
        short_w, med_w, long_w = 0.40, 0.40, 0.20
        weight_label = "灵敏动量（短40% / 中40% / 长20%）"
    elif has_long_hint:
        short_w, med_w, long_w = 0.20, 0.50, 0.30
        weight_label = "稳健中长线（短20% / 中50% / 长30%）"
    else:
        short_w, med_w, long_w = 0.25, 0.45, 0.30
        weight_label = "均衡趋势（短25% / 中45% / 长30%）"

    # 6. Top-N brief picks (full digit boundaries + explicit clamping warning if out of 1..10)
    brief_top_n = 5
    m_top = _TOP_N_RE.search(raw)
    if m_top:
        cand_n = int(m_top.group(1))
        if 1 <= cand_n <= 10:
            brief_top_n = cand_n
        else:
            brief_top_n = max(1, min(10, cand_n))
            warnings.append(f"检测到精选数量 {cand_n}，热度榜单支持 1–10 个品种，已自动调整为 Top {brief_top_n}。")

    # 7. Schedule & delivery intent hints (negation takes precedence; never auto-creates external delivery targets!)
    negates_schedule = bool(_SCHEDULE_NEGATION_RE.search(raw))
    negates_group = bool(_GROUP_NEGATION_RE.search(raw))
    enabled_schedule = (not negates_schedule) and any(h in raw for h in _SCHEDULE_HINTS)
    wants_group = (not negates_group) and (not negates_schedule) and any(h in raw for h in _GROUP_HINTS)
    wants_email = any(h in lower for h in _EMAIL_HINTS)
    if negates_schedule:
        warnings.append("检测到关闭/取消自动推送的否定表述，已将每日 15:30 自动调度保持为关闭状态。")
    if wants_group:
        warnings.append("检测到群推送意向：确认配置后，请在下方「飞书群机器人」绑定并完成 6 位群验证码确认，即可每日自动投递到群。")

    # Validate strictly through the exact Pydantic request model used by PUT /market-config
    req_model = MarketConfigUpdateRequest(
        enabled=enabled_schedule,
        scope=scope,  # type: ignore[arg-type]
        custom_symbols=custom_symbols if scope == "custom" else None,
        brief_symbols=brief_symbols,
        ma_window=ma_window,
        short_weight=short_w,
        medium_weight=med_w,
        long_weight=long_w,
        top_n_per_direction=10,
        include_brief_top_n=brief_top_n,
        include_fundamentals=False,
        include_watchlist_14_highlight=True,
        timezone="Asia/Shanghai",
        schedule_hour=15,
        schedule_minute=30,
    )

    scope_zh = {
        "all_domestic": "全市场 63 品种 / 10 大板块",
        "watchlist_14": "核心 14 关注品种",
        "custom": f"自定义 {len(custom_symbols or [])} 个品种",
    }[scope]
    parts = [f"范围：{scope_zh}", f"核心均线：MA{ma_window}", f"周期权重：{weight_label}"]
    if matched_sectors:
        parts.append("命中板块：" + "、".join(CN_FUTURES_SECTORS[s] for s in matched_sectors))
    if matched_symbols:
        names = [f"{CN_FUTURES_CATALOG[s].name_zh}({s})" for s in matched_symbols[:10]]
        suffix = f" 等 {len(matched_symbols)} 个" if len(matched_symbols) > 10 else ""
        parts.append("关注品种：" + "、".join(names) + suffix)
    parts.append("每日 15:30 自动调度：" + ("开启" if enabled_schedule else "暂不开启（可随时勾选）"))

    return {
        "proposed_config": req_model.model_dump(exclude_none=True),
        "matched_symbols": [
            {"symbol": s, "name_zh": CN_FUTURES_CATALOG[s].name_zh, "sector_zh": CN_FUTURES_CATALOG[s].sector_zh}
            for s in (custom_symbols if scope == "custom" else matched_symbols)
        ],
        "matched_sectors": [
            {"sector": sec, "sector_zh": CN_FUTURES_SECTORS[sec]} for sec in matched_sectors
        ],
        "weight_label": weight_label,
        "explanation_zh": " ｜ ".join(parts),
        "warnings": warnings,
        "wants_group_delivery": wants_group,
        "wants_email_delivery": wants_email,
    }
