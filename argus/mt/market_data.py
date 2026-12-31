"""Phase 2A Structured Commodity Market Trend, Trading Heat & WeChat Daily Briefing Engine.

Design invariants:
1. 100% deterministic numerical computation from validated daily OHLCV + Open Interest bars:
   short MA (`ma_window`, default 20), long MA (`long_ma_window`, default 60), 5-day MA slope,
   consecutive days above/below MA, strict full-window Donchian channel breakout (`>` / `<` over
   prior `w` bars), Kaufman `w`-day efficiency ratio, simple `w`-day mean True Range (`SMA-TR`),
   consistent price-unit `(close - ma) / atr`, volume ratio vs prior `w`-day mean, nullable OI
   changes & sample-accurate percentile rank, and continuous-contract rollover gap detection.
2. Bidirectional (long + short) ranking tailored for 20-day moving-average medium/long-term
   trend trading (1–2 month holding horizon).
3. All outbound network requests pass exclusively through ARGUS `SafeAsyncTransport`, bounded by
   an event-loop-shared outbound semaphore and overall deadline. Detailed exception details are
   redacted and logged internally; only fixed sanitized error codes reach external responses.
4. Explicit licensing & scope gate: `CN_FUTURES_MARKET_LICENSE_POLICY` enforces
   `internal_research_only` (default-deny public redistribution; in-app/internal team display only).
   External news headlines are scrubbed of control chars and trade-directive imperatives, and
   disabled/failed/partial fundamental states are disclosed honestly.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import math
import re
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from typing import Any, Literal
from weakref import WeakKeyDictionary
from zoneinfo import ZoneInfo

from ..security import create_safe_async_client, redact_secrets, safe_async_request
from .models import LicensePolicy

logger = logging.getLogger(__name__)

_SHANGHAI_TZ = ZoneInfo("Asia/Shanghai")
_JSON_ARRAY_RE = re.compile(r"\[.*\]", re.S)
_FUTUREMARKET_LINK_RE = re.compile(
    r'href="(https?://finance\.sina\.com\.cn/money/future/[^"]+)"[^>]*>([^<]{6,80})<'
)
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\ufeff]+")

# Match corporate equity buyback notices WITHOUT catching central-bank "逆回购"
_CORP_BUYBACK_RE = re.compile(
    r"(?<!逆)回购(?:[0-9]|股份|股票|计划|进展|注销|公告|金额|资金|a股|h股)",
    re.IGNORECASE,
)

# Reject/filter external headlines containing imperative trade directives (matched on whitespace-stripped text)
_TRADE_DIRECTIVE_RE = re.compile(
    r"(?:(?:建议|立即|强烈建议|果断|逢低|逢高|顺势|分批|及时|尽快|可以|应当|不妨|推荐)"
    r"(?:买入|卖出|做多|做空|开多|开空|平仓|清仓|减仓|加仓|建仓|抄底|逃顶))"
    r"|(?:买入|卖出|做多|做空|开多|开空|平仓|清仓|满仓|重仓|止损位|目标价位|抄底|逃顶)"
)

FundamentalsStatusKind = Literal["ok", "partial", "fetch_failed", "disabled"]

# Unified license policy for public Sina/WSCN China futures market & flash endpoints
CN_FUTURES_MARKET_LICENSE_POLICY = LicensePolicy(
    license_class="internal_research_only",
    allow_ingest=True,
    allow_store_full_text=False,
    allow_llm_process=False,
    allow_display_in_app=True,
    allow_export=False,
    reviewed_at="2026-12-30",
    terms_url="internal://argus/cn-futures-internal-research-only",
)

# Shared cross-request outbound concurrency limit per active event loop
_LOOP_SEMAPHORES: WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore] = WeakKeyDictionary()
_MAX_GLOBAL_OUTBOUND_CONCURRENCY = 12


def _get_outbound_semaphore() -> asyncio.Semaphore:
    loop = asyncio.get_running_loop()
    sem = _LOOP_SEMAPHORES.get(loop)
    if sem is None:
        sem = asyncio.Semaphore(_MAX_GLOBAL_OUTBOUND_CONCURRENCY)
        _LOOP_SEMAPHORES[loop] = sem
    return sem


@dataclass(frozen=True, slots=True)
class FuturesInstrumentSpec:
    symbol: str
    name_zh: str
    exchange: str
    sector: str
    sector_zh: str
    unit: str
    price_decimals: int
    keywords: tuple[str, ...]
    macro_keywords: tuple[str, ...] = ()
    exclude_keywords: tuple[str, ...] = ()
    default_selected: bool = True


_GLOBAL_NOISE_TERMS: tuple[str, ...] = (
    # Listed-company corporate equity notices (note: stock buybacks handled by _CORP_BUYBACK_RE)
    "董事会", "增持", "减持", "聘任", "投资者关系", "关联交易",
    "定增", "首发上市", "业绩预告", "股票交易异常波动", "停牌", "复牌",
    "拟收购", "股东大会", "高管", "募集资金", "中标", "a股股份", "h股",
    # US equity / ETF / mutual-fund roundups
    "美股盘前", "美股三大股指", "道指期货", "纳指期货", "标普500", "中概股",
    "港股通", "etf", "基金收跌", "基金收涨", "qdii", "公募基金",
)

_PRICE_ECHO_TERMS: tuple[str, ...] = (
    "夜盘收涨", "夜盘收跌", "夜盘至多收", "夜盘至少收", "夜盘收盘",
    "日盘收涨", "日盘收跌", "期货夜盘", "期货收盘", "国内期货收盘",
    "商品期货收盘", "主力合约跌超", "主力合约涨超", "主力合约收涨",
    "主力合约收跌", "收盘跌超", "收盘涨超", "至多跌", "至少跌",
    "至多涨", "至少涨",
)

_FUNDAMENTAL_SIGNAL_TERMS: tuple[str, ...] = (
    "库存", "仓单", "产量", "开工", "压榨", "到港", "出口", "进口",
    "配额", "限产", "检修", "停产", "复产", "收储", "抛储", "关税",
    "补贴", "供需", "升贴水", "基差", "矿山", "矿端", "锂矿", "铜矿",
    "镍矿", "煤矿", "炼厂", "冶炼", "能繁", "出栏", "屠宰", "mpob",
    "usda", "eia", "opec", "lme", "pmi", "社融", "降准", "降息", "lpr",
    "逆回购", "mlf", "美联储", "fomc", "央行", "基本面", "研报", "展望",
    "分析", "预期", "报告", "公告", "交割", "保证金", "涨跌停板", "购金",
)


CN_FUTURES_SECTORS: dict[str, str] = {
    "precious_metals": "贵金属",
    "base_metals": "有色金属",
    "new_energy": "新能源与硅材",
    "ferrous": "黑色系",
    "energy": "能源油气",
    "chemicals": "化工建材",
    "agri_oil": "油脂油料",
    "agri_softs": "农副养殖",
    "equity_index": "金融股指",
    "treasury_bonds": "国债期货",
}


def _spec(
    symbol: str,
    name_zh: str,
    exchange: str,
    sector: str,
    unit: str,
    price_decimals: int,
    keywords: tuple[str, ...],
    *,
    macro_keywords: tuple[str, ...] = (),
    exclude_keywords: tuple[str, ...] = (),
    default_selected: bool = False,
) -> FuturesInstrumentSpec:
    return FuturesInstrumentSpec(
        symbol=symbol,
        name_zh=name_zh,
        exchange=exchange,
        sector=sector,
        sector_zh=CN_FUTURES_SECTORS[sector],
        unit=unit,
        price_decimals=price_decimals,
        keywords=keywords,
        macro_keywords=macro_keywords,
        exclude_keywords=exclude_keywords,
        default_selected=default_selected,
    )


# 63 live-verified liquid China domestic futures across 10 standard sectors.
# `default_selected=True` marks the user's 14 core watchlist varieties (DEFAULT_14_SYMBOLS).
CN_FUTURES_CATALOG: dict[str, FuturesInstrumentSpec] = {
    # --- 1. 贵金属 (2) ---
    "AU0": _spec(
        "AU0", "黄金", "SHFE", "precious_metals", "元/克", 2,
        ("黄金", "沪金", "期金", "COMEX金", "现货黄金", "央行购金", "黄金储备", "金价"),
        macro_keywords=("美联储", "FOMC", "实际利率", "降息预期", "鲍威尔"),
        exclude_keywords=("黄金周", "黄金时段", "黄金时代", "发展黄金期", "黄金ETF", "黄金基金"),
        default_selected=True,
    ),
    "AG0": _spec(
        "AG0", "白银", "SHFE", "precious_metals", "元/千克", 0,
        ("白银", "沪银", "期银", "现货白银", "COMEX银", "金银比", "白银库存", "银价"),
        exclude_keywords=("白银市", "白银有色", "白银ETF", "白银基金"),
        default_selected=True,
    ),
    # --- 2. 有色金属 (7) ---
    "CU0": _spec(
        "CU0", "铜", "SHFE", "base_metals", "元/吨", 0,
        ("沪铜", "伦铜", "LME铜", "铜库存", "铜矿", "铜精矿", "TC/RC", "电解铜", "精炼铜", "智利铜", "铜冶炼"),
        exclude_keywords=("青铜", "铜牌", "铜ETF"),
        default_selected=True,
    ),
    "AL0": _spec(
        "AL0", "铝", "SHFE", "base_metals", "元/吨", 0,
        ("沪铝", "伦铝", "LME铝", "铝库存", "电解铝", "铝土矿", "原铝"),
    ),
    "ZN0": _spec(
        "ZN0", "锌", "SHFE", "base_metals", "元/吨", 0,
        ("沪锌", "伦锌", "LME锌", "锌库存", "锌矿", "精炼锌", "镀锌"),
    ),
    "PB0": _spec(
        "PB0", "铅", "SHFE", "base_metals", "元/吨", 0,
        ("沪铅", "伦铅", "LME铅", "铅库存", "原生铅", "再生铅", "铅蓄电池"),
    ),
    "NI0": _spec(
        "NI0", "镍", "SHFE", "base_metals", "元/吨", 0,
        ("沪镍", "伦镍", "LME镍", "镍库存", "镍矿", "印尼镍", "硫酸镍", "纯镍", "镍铁", "精炼镍"),
        macro_keywords=("不锈钢排产", "不锈钢库存"),
        exclude_keywords=("镍氢",),
        default_selected=True,
    ),
    "SN0": _spec(
        "SN0", "锡", "SHFE", "base_metals", "元/吨", 0,
        ("沪锡", "伦锡", "LME锡", "锡库存", "锡矿", "缅甸锡", "精炼锡"),
    ),
    "AO0": _spec(
        "AO0", "氧化铝", "SHFE", "base_metals", "元/吨", 0,
        ("氧化铝", "铝土矿", "几内亚铝土矿", "氧化铝库存", "氧化铝产能"),
    ),
    # --- 3. 新能源与硅材 (3) ---
    "LC0": _spec(
        "LC0", "碳酸锂", "GFEX", "new_energy", "元/吨", 0,
        ("碳酸锂", "锂矿", "锂辉石", "锂云母", "锂盐", "电池级碳酸锂", "碳酸锂库存", "碳酸锂期货"),
        macro_keywords=("储能电芯", "动力电池装车", "锂电排产"),
        default_selected=True,
    ),
    "PS0": _spec(
        "PS0", "多晶硅", "GFEX", "new_energy", "元/吨", 0,
        ("多晶硅", "硅料", "致密料", "N型料", "多晶硅期货", "多晶硅库存"),
        macro_keywords=("光伏硅片", "组件排产", "光伏行业协会"),
        default_selected=True,
    ),
    "SI0": _spec(
        "SI0", "工业硅", "GFEX", "new_energy", "元/吨", 0,
        ("工业硅", "金属硅", "有机硅", "工业硅库存", "工业硅仓单"),
    ),
    # --- 4. 黑色系 (8) ---
    "RB0": _spec(
        "RB0", "螺纹钢", "SHFE", "ferrous", "元/吨", 0,
        ("螺纹钢", "建材成交", "粗钢产量", "钢材库存", "高炉开工"),
    ),
    "HC0": _spec(
        "HC0", "热卷", "SHFE", "ferrous", "元/吨", 0,
        ("热卷", "热轧卷板", "板材需求", "钢材出口"),
    ),
    "I0": _spec(
        "I0", "铁矿石", "DCE", "ferrous", "元/吨", 1,
        ("铁矿石", "铁矿", "澳巴发运", "港口铁矿库存", "日均铁水"),
    ),
    "JM0": _spec(
        "JM0", "焦煤", "DCE", "ferrous", "元/吨", 1,
        ("焦煤", "炼焦煤", "蒙煤", "双焦", "焦炭", "焦化厂", "焦煤库存", "煤矿安监"),
        macro_keywords=("铁水产量", "钢厂高炉"),
        default_selected=True,
    ),
    "J0": _spec(
        "J0", "焦炭", "DCE", "ferrous", "元/吨", 1,
        ("焦炭", "双焦", "焦企提涨", "焦企提降", "焦炭库存"),
    ),
    "SF0": _spec(
        "SF0", "硅铁", "ZCE", "ferrous", "元/吨", 0,
        ("硅铁", "铁合金", "兰炭", "硅铁钢招"),
    ),
    "SM0": _spec(
        "SM0", "锰硅", "ZCE", "ferrous", "元/吨", 0,
        ("锰硅", "硅锰", "锰矿", "锰硅钢招"),
    ),
    "SS0": _spec(
        "SS0", "不锈钢", "SHFE", "ferrous", "元/吨", 0,
        ("不锈钢", "300系", "不锈钢库存", "镍铁"),
    ),
    # --- 5. 能源油气 (5) ---
    "SC0": _spec(
        "SC0", "原油", "INE", "energy", "元/桶", 1,
        ("INE原油", "SC原油", "国际油价", "布伦特", "WTI原油", "OPEC", "EIA原油"),
        exclude_keywords=("原油ETF", "布油基金", "油气ETF"),
    ),
    "FU0": _spec(
        "FU0", "燃料油", "SHFE", "energy", "元/吨", 0,
        ("燃料油", "高硫燃料油", "低硫燃料油", "新加坡燃油", "船用燃料油", "保税船燃"),
        macro_keywords=("布伦特", "WTI原油", "国际油价", "OPEC", "EIA原油", "炼厂开工", "霍尔木兹"),
        exclude_keywords=("原油ETF", "布油基金", "油气ETF"),
        default_selected=True,
    ),
    "LU0": _spec(
        "LU0", "低硫燃料油", "INE", "energy", "元/吨", 0,
        ("低硫燃料油", "低硫燃油", "船燃", "新加坡低硫"),
        macro_keywords=("布伦特", "WTI原油", "国际油价"),
    ),
    "BU0": _spec(
        "BU0", "沥青", "SHFE", "energy", "元/吨", 0,
        ("石油沥青", "沥青库存", "沥青开工", "沥青裂解"),
        macro_keywords=("布伦特", "国际油价"),
    ),
    "PG0": _spec(
        "PG0", "液化石油气", "DCE", "energy", "元/吨", 0,
        ("液化石油气", "LPG", "丙烷", "PDH装置", "CP官价"),
    ),
    # --- 6. 化工建材 (15) ---
    "SA0": _spec(
        "SA0", "纯碱", "ZCE", "chemicals", "元/吨", 0,
        ("纯碱", "重质纯碱", "轻质纯碱", "碱厂", "纯碱库存", "纯碱装置", "纯碱开工"),
        macro_keywords=("浮法玻璃", "光伏玻璃"),
        default_selected=True,
    ),
    "FG0": _spec(
        "FG0", "玻璃", "ZCE", "chemicals", "元/吨", 0,
        ("浮法玻璃", "玻璃产销", "玻璃库存", "玻璃冷修"),
    ),
    "MA0": _spec(
        "MA0", "甲醇", "ZCE", "chemicals", "元/吨", 0,
        ("甲醇", "甲醇港口库存", "煤制甲醇", "MTO装置"),
    ),
    "TA0": _spec(
        "TA0", "PTA", "ZCE", "chemicals", "元/吨", 0,
        ("PTA", "聚酯开工", "PTA加工费", "PTA检修"),
    ),
    "PP0": _spec(
        "PP0", "聚丙烯", "DCE", "chemicals", "元/吨", 0,
        ("聚丙烯", "PP库存", "PP检修", "塑编"),
    ),
    "L0": _spec(
        "L0", "塑料(LLDPE)", "DCE", "chemicals", "元/吨", 0,
        ("聚乙烯", "LLDPE", "农膜需求", "塑料库存"),
    ),
    "V0": _spec(
        "V0", "PVC", "DCE", "chemicals", "元/吨", 0,
        ("PVC", "电石法", "PVC库存", "氯碱"),
    ),
    "EG0": _spec(
        "EG0", "乙二醇", "DCE", "chemicals", "元/吨", 0,
        ("乙二醇", "MEG", "乙二醇港口库存", "煤制乙二醇"),
    ),
    "EB0": _spec(
        "EB0", "苯乙烯", "DCE", "chemicals", "元/吨", 0,
        ("苯乙烯", "纯苯", "苯乙烯港口库存", "EPS"),
    ),
    "RU0": _spec(
        "RU0", "天然橡胶", "SHFE", "chemicals", "元/吨", 0,
        ("天然橡胶", "沪胶", "天胶库存", "泰国胶水", "全钢胎"),
    ),
    "BR0": _spec(
        "BR0", "丁二烯橡胶", "SHFE", "chemicals", "元/吨", 0,
        ("丁二烯橡胶", "顺丁橡胶", "合成橡胶", "丁二烯"),
    ),
    "PX0": _spec(
        "PX0", "对二甲苯", "ZCE", "chemicals", "元/吨", 0,
        ("对二甲苯", "PX开工", "PXN价差", "芳烃"),
    ),
    "SH0": _spec(
        "SH0", "烧碱", "ZCE", "chemicals", "元/吨", 0,
        ("烧碱", "液碱", "氯碱装置", "烧碱库存"),
    ),
    "UR0": _spec(
        "UR0", "尿素", "ZCE", "chemicals", "元/吨", 0,
        ("尿素", "尿素日产", "尿素出口", "春耕化肥"),
    ),
    "SP0": _spec(
        "SP0", "纸浆", "SHFE", "chemicals", "元/吨", 0,
        ("纸浆", "针叶浆", "阔叶浆", "纸浆港口库存"),
    ),
    # --- 7. 油脂油料 (7) ---
    "P0": _spec(
        "P0", "棕榈油", "DCE", "agri_oil", "元/吨", 0,
        ("棕榈油", "棕油", "MPOB", "马来西亚棕榈", "印尼棕榈", "马棕", "棕榈油库存", "棕榈油出口"),
        macro_keywords=("B40", "B50", "生物柴油"),
        default_selected=True,
    ),
    "Y0": _spec(
        "Y0", "豆油", "DCE", "agri_oil", "元/吨", 0,
        ("豆油", "豆油库存", "豆油成交", "美豆油"),
    ),
    "OI0": _spec(
        "OI0", "菜油", "ZCE", "agri_oil", "元/吨", 0,
        ("菜油", "菜籽油", "油菜籽", "加菜籽"),
    ),
    "M0": _spec(
        "M0", "豆粕", "DCE", "agri_oil", "元/吨", 0,
        ("豆粕", "美豆", "巴西大豆", "阿根廷大豆", "油厂压榨", "大豆到港", "豆粕库存", "豆粕成交"),
        macro_keywords=("USDA大豆", "大豆进口"),
        exclude_keywords=("豆粕ETF",),
        default_selected=True,
    ),
    "RM0": _spec(
        "RM0", "菜粕", "ZCE", "agri_oil", "元/吨", 0,
        ("菜粕", "菜籽粕", "水产饲料", "豆菜粕价差"),
    ),
    "A0": _spec(
        "A0", "豆一", "DCE", "agri_oil", "元/吨", 0,
        ("豆一", "国产大豆", "非转基因大豆", "东北大豆"),
    ),
    "B0": _spec(
        "B0", "豆二", "DCE", "agri_oil", "元/吨", 0,
        ("豆二", "进口大豆", "巴西大豆", "美豆"),
    ),
    # --- 8. 农副养殖 (9) ---
    "C0": _spec(
        "C0", "玉米", "DCE", "agri_softs", "元/吨", 0,
        ("玉米", "北港玉米", "美玉米", "玉米收储", "深加工玉米", "玉米库存", "中储粮玉米"),
        macro_keywords=("饲用谷物", "农业农村部"),
        default_selected=True,
    ),
    "CS0": _spec(
        "CS0", "玉米淀粉", "DCE", "agri_softs", "元/吨", 0,
        ("玉米淀粉", "淀粉企业开机", "淀粉库存"),
    ),
    "LH0": _spec(
        "LH0", "生猪", "DCE", "agri_softs", "元/吨", 0,
        ("生猪", "猪价", "能繁母猪", "出栏均重", "二次育肥", "仔猪", "生猪屠宰", "生猪存栏", "生猪出栏"),
        macro_keywords=("猪肉价格", "菜篮子"),
        default_selected=True,
    ),
    "JD0": _spec(
        "JD0", "鸡蛋", "DCE", "agri_softs", "元/500千克", 0,
        ("鸡蛋", "蛋价", "在产蛋鸡存栏", "淘汰鸡"),
    ),
    "CF0": _spec(
        "CF0", "棉花", "ZCE", "agri_softs", "元/吨", 0,
        ("棉花", "郑棉", "新疆棉", "ICE期棉", "纺企开工"),
    ),
    "SR0": _spec(
        "SR0", "白糖", "ZCE", "agri_softs", "元/吨", 0,
        ("白糖", "郑糖", "原糖", "巴西甘蔗", "食糖产销"),
    ),
    "AP0": _spec(
        "AP0", "苹果", "ZCE", "agri_softs", "元/吨", 0,
        ("苹果期货", "冷库苹果", "苹果入库", "陕西苹果"),
    ),
    "PK0": _spec(
        "PK0", "花生", "ZCE", "agri_softs", "元/吨", 0,
        ("花生期货", "油料米", "花生油厂"),
    ),
    "CJ0": _spec(
        "CJ0", "红枣", "ZCE", "agri_softs", "元/吨", 0,
        ("红枣期货", "新疆红枣", "灰枣"),
    ),
    # --- 9. 金融股指 (4) ---
    "IF0": _spec(
        "IF0", "股指(沪深300)", "CFFEX", "equity_index", "点", 1,
        ("沪深300", "中金所", "国内股指期货", "沪深300股指", "A股三大指数", "上证指数", "深证成指", "创业板指"),
        macro_keywords=("央行公开市场", "逆回购", "降准", "社融", "官方制造业PMI", "LPR", "北向资金"),
        exclude_keywords=("美股", "道指", "纳指", "标普", "欧洲股市", "日经"),
        default_selected=True,
    ),
    "IH0": _spec(
        "IH0", "股指(上证50)", "CFFEX", "equity_index", "点", 1,
        ("上证50", "中金所", "A股三大指数", "大盘蓝筹"),
        macro_keywords=("央行公开市场", "逆回购", "降准", "社融"),
        exclude_keywords=("美股", "道指", "纳指", "标普"),
    ),
    "IC0": _spec(
        "IC0", "股指(中证500)", "CFFEX", "equity_index", "点", 1,
        ("中证500", "中金所", "A股三大指数"),
        macro_keywords=("央行公开市场", "逆回购", "降准", "社融"),
        exclude_keywords=("美股", "道指", "纳指", "标普"),
    ),
    "IM0": _spec(
        "IM0", "股指(中证1000)", "CFFEX", "equity_index", "点", 1,
        ("中证1000", "中金所", "A股三大指数"),
        macro_keywords=("央行公开市场", "逆回购", "降准", "社融"),
        exclude_keywords=("美股", "道指", "纳指", "标普"),
    ),
    # --- 10. 国债期货 (3) ---
    "T0": _spec(
        "T0", "10年期国债", "CFFEX", "treasury_bonds", "元", 3,
        ("10年期国债", "十年期国债", "国债期货", "国债收益率"),
        macro_keywords=("央行公开市场", "逆回购", "降准", "MLF"),
    ),
    "TF0": _spec(
        "TF0", "5年期国债", "CFFEX", "treasury_bonds", "元", 3,
        ("5年期国债", "五年期国债", "国债期货"),
        macro_keywords=("央行公开市场", "逆回购", "降准"),
    ),
    "TL0": _spec(
        "TL0", "30年期国债", "CFFEX", "treasury_bonds", "元", 3,
        ("30年期国债", "三十年期国债", "超长期特别国债", "国债期货"),
        macro_keywords=("央行公开市场", "降准"),
    ),
}

DEFAULT_14_SYMBOLS: tuple[str, ...] = tuple(
    sym for sym, spec in CN_FUTURES_CATALOG.items() if spec.default_selected
)
ALL_DOMESTIC_SYMBOLS: tuple[str, ...] = tuple(CN_FUTURES_CATALOG.keys())


def validate_and_normalize_symbols(
    symbols: list[str] | None,
    *,
    max_count: int = 20,
    default_scope: Literal["watchlist_14", "all_domestic"] = "watchlist_14",
) -> list[str]:
    """Validate requested symbols against CN_FUTURES_CATALOG, deduplicating in order.

    `None` means omitted (returns default scope symbols). Explicitly empty or blank lists raise ValueError.
    """
    if symbols is None:
        return list(ALL_DOMESTIC_SYMBOLS if default_scope == "all_domestic" else DEFAULT_14_SYMBOLS)
    if len(symbols) == 0:
        raise ValueError("symbols must not be empty when explicitly provided")
    limit = max(1, int(max_count))
    if len(symbols) > limit:
        raise ValueError(f"symbols may contain at most {limit} instruments")
    deduped: list[str] = []
    seen: set[str] = set()
    for raw in symbols:
        s = str(raw or "").strip().upper()
        if not s:
            raise ValueError("Blank symbol is not allowed")
        if s not in seen:
            seen.add(s)
            deduped.append(s)
    unknown = [s for s in deduped if s not in CN_FUTURES_CATALOG]
    if unknown:
        raise ValueError(f"Unknown China futures symbol(s): {', '.join(unknown[:10])}")
    return deduped


def list_futures_sectors_public() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for sec_id, sec_zh in CN_FUTURES_SECTORS.items():
        members = [spec.symbol for spec in CN_FUTURES_CATALOG.values() if spec.sector == sec_id]
        out.append({"sector": sec_id, "sector_zh": sec_zh, "count": len(members), "symbols": members})
    return out


def list_futures_catalog_public() -> list[dict[str, Any]]:
    return [
        {
            "symbol": spec.symbol,
            "name_zh": spec.name_zh,
            "exchange": spec.exchange,
            "sector": spec.sector,
            "sector_zh": spec.sector_zh,
            "unit": spec.unit,
            "default_selected": spec.default_selected,
        }
        for spec in CN_FUTURES_CATALOG.values()
    ]


def _parse_finite_float(val: Any) -> float | None:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, str) and not val.strip():
        return None
    try:
        out = float(val)
    except (TypeError, ValueError):
        return None
    return out if math.isfinite(out) else None


def _sanitize_bars(
    raw_bars: list[dict[str, Any]],
    *,
    max_trade_date: date | None = None,
    dropped_future_dates: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Validate strict date bounds (never future dates), finite positive OHLC, nullable volume/OI, and date dedup."""
    ceiling_date = max_trade_date or datetime.now(_SHANGHAI_TZ).date()
    by_date: dict[str, dict[str, Any]] = {}
    for row in raw_bars:
        if not isinstance(row, dict):
            continue
        d_raw = str(row.get("date") or row.get("d") or "").strip()[:10]
        try:
            parsed_d = date.fromisoformat(d_raw)
        except ValueError:
            continue
        if parsed_d > ceiling_date:
            if dropped_future_dates is not None and parsed_d.isoformat() not in dropped_future_dates:
                dropped_future_dates.append(parsed_d.isoformat())
            continue
        d_iso = parsed_d.isoformat()

        # Strict OHLC validation: never fabricate missing/invalid open/high/low from close
        o_val = _parse_finite_float(row.get("open") if "open" in row else row.get("o"))
        h_val = _parse_finite_float(row.get("high") if "high" in row else row.get("h"))
        l_val = _parse_finite_float(row.get("low") if "low" in row else row.get("l"))
        c_val = _parse_finite_float(row.get("close") if "close" in row else row.get("c"))
        if any(v is None or v <= 0.0 for v in (o_val, h_val, l_val, c_val)):
            continue
        assert o_val is not None and h_val is not None and l_val is not None and c_val is not None

        # Reject corrupted bars with inverted OHLC envelopes
        if h_val < max(o_val, c_val) - 1e-9 or l_val > min(o_val, c_val) + 1e-9 or h_val < l_val:
            continue

        # Preserve missing/invalid volume and OI as None instead of fabricating 0
        v_raw = _parse_finite_float(row.get("volume") if "volume" in row else row.get("v"))
        vol_val: float | None = v_raw if (v_raw is not None and v_raw >= 0.0) else None

        oi_raw = _parse_finite_float(row.get("open_interest") if "open_interest" in row else row.get("p"))
        oi_val: float | None = oi_raw if (oi_raw is not None and oi_raw > 0.0) else None

        s_raw = _parse_finite_float(row.get("settlement") if "settlement" in row else row.get("s"))
        settle_val = s_raw if (s_raw is not None and s_raw > 0.0) else c_val

        by_date[d_iso] = {
            "date": d_iso,
            "open": o_val,
            "high": h_val,
            "low": l_val,
            "close": c_val,
            "volume": vol_val,
            "open_interest": oi_val,
            "settlement": settle_val,
        }

    return [by_date[d] for d in sorted(by_date.keys())]


async def fetch_cn_futures_daily_bars_async(
    symbols: list[str],
    *,
    timeout_seconds: float = 12.0,
    overall_timeout_seconds: float | None = None,
    max_concurrency: int = 8,
    max_trade_date: date | None = None,
    defer_future_date_check: bool = False,
) -> tuple[dict[str, list[dict[str, Any]]], list[dict[str, str]]]:
    """Fetch real China futures continuous daily K-lines via SafeAsyncTransport with shared concurrency & deadline."""
    clean_syms = list(dict.fromkeys(s.strip().upper() for s in symbols if s.strip().upper() in CN_FUTURES_CATALOG))
    bars_by_symbol: dict[str, list[dict[str, Any]]] = {}
    errors: list[dict[str, str]] = []
    req_sem = asyncio.Semaphore(max(1, min(int(max_concurrency), 10)))
    global_sem = _get_outbound_semaphore()
    eff_deadline = (
        float(overall_timeout_seconds)
        if overall_timeout_seconds is not None
        else (35.0 if len(clean_syms) > 20 else 25.0)
    )

    async def _run_all() -> None:
        async with create_safe_async_client(timeout=timeout_seconds) as cli:
            async def _one(sym: str) -> None:
                url = (
                    "https://stock2.finance.sina.com.cn/futures/api/jsonp.php/"
                    f"var%20_argus=/InnerFuturesNewService.getDailyKLine?symbol={sym}"
                )
                async with global_sem:
                    async with req_sem:
                        try:
                            resp = await safe_async_request(
                                cli,
                                "GET",
                                url,
                                headers={"Referer": "https://finance.sina.com.cn/"},
                            )
                            if resp.status_code != 200:
                                code = f"HTTP_{resp.status_code}"
                                errors.append({"symbol": sym, "code": code, "error": code})
                                return
                            m = _JSON_ARRAY_RE.search(resp.text)
                            if not m:
                                errors.append({"symbol": sym, "code": "PARSE_ERROR", "error": "PARSE_ERROR"})
                                return
                            raw_rows = json.loads(m.group(0))
                            if not isinstance(raw_rows, list):
                                errors.append({"symbol": sym, "code": "PARSE_ERROR", "error": "PARSE_ERROR"})
                                return
                            bars_by_symbol[sym] = _sanitize_bars(
                                raw_rows[-180:],
                                max_trade_date=(date.max if defer_future_date_check else max_trade_date),
                            )
                        except asyncio.TimeoutError:
                            errors.append({"symbol": sym, "code": "TIMEOUT", "error": "TIMEOUT"})
                        except json.JSONDecodeError as exc:
                            logger.warning("CN futures JSON parse error for %s: %s", sym, redact_secrets(str(exc)))
                            errors.append({"symbol": sym, "code": "PARSE_ERROR", "error": "PARSE_ERROR"})
                        except Exception as exc:
                            logger.warning(
                                "CN futures fetch error for %s: %s: %s",
                                sym,
                                type(exc).__name__,
                                redact_secrets(str(exc))[:200],
                            )
                            errors.append({"symbol": sym, "code": "NETWORK_ERROR", "error": "NETWORK_ERROR"})

            await asyncio.gather(*(_one(s) for s in clean_syms))

    try:
        await asyncio.wait_for(_run_all(), timeout=max(2.0, eff_deadline))
    except asyncio.TimeoutError:
        done_syms = set(bars_by_symbol.keys()) | {e["symbol"] for e in errors}
        for sym in clean_syms:
            if sym not in done_syms:
                errors.append({"symbol": sym, "code": "TIMEOUT", "error": "TIMEOUT"})

    return bars_by_symbol, errors


def compute_trend_heat_metrics(
    spec: FuturesInstrumentSpec,
    bars: list[dict[str, Any]],
    *,
    ma_window: int = 20,
    max_trade_date: date | None = None,
) -> dict[str, Any] | None:
    """Deterministically compute MA trend structure, Kaufman ER, SMA-TR ATR, volume/OI heat, and rollover checks.

    - Breakout uses exact full `w` prior bars `[-(w+1):-1]` with strict inequalities (`>` / `<`).
    - `atr_val` is the simple `w`-day arithmetic mean of True Range (`SMA-TR`), and
      `dist_ma_in_atr = (close - ma_val) / atr_val` (exact consistent price units).
    - `long_ma_window` is `60` when `w <= 40` (or `w * 3` if a direct caller passes a larger window),
      guaranteeing the long-term reference MA is strictly longer than `ma_window`.
    """
    w = max(5, int(ma_window))
    clean_bars = _sanitize_bars(bars, max_trade_date=max_trade_date)
    if len(clean_bars) < w + 6:
        return None

    long_w = 60 if w <= 40 else w * 3
    closes = [float(b["close"]) for b in clean_bars]
    highs = [float(b["high"]) for b in clean_bars]
    lows = [float(b["low"]) for b in clean_bars]
    opens = [float(b["open"]) for b in clean_bars]
    vols: list[float | None] = [b.get("volume") for b in clean_bars]
    ois: list[float | None] = [b.get("open_interest") for b in clean_bars]
    dates = [str(b["date"]) for b in clean_bars]

    latest = clean_bars[-1]
    close = closes[-1]
    prev_close = closes[-2]
    ret_1d_pct = ((close - prev_close) / prev_close * 100.0) if prev_close > 0 else 0.0
    ret_5d_pct = ((close - closes[-6]) / closes[-6] * 100.0) if len(closes) >= 6 and closes[-6] > 0 else 0.0
    ret_window_pct = ((close - closes[-(w + 1)]) / closes[-(w + 1)] * 100.0) if closes[-(w + 1)] > 0 else 0.0

    # Rolling short-MA series
    ma_series: list[float] = []
    for idx in range(w - 1, len(closes)):
        ma_series.append(sum(closes[idx - w + 1 : idx + 1]) / w)
    ma_val = ma_series[-1]
    ma_prev5 = ma_series[-6] if len(ma_series) >= 6 else ma_series[0]
    ma_slope_5d_pct = ((ma_val - ma_prev5) / ma_prev5 * 100.0) if ma_prev5 > 0 else 0.0
    dist_ma_pct = ((close - ma_val) / ma_val * 100.0) if ma_val > 0 else 0.0

    long_ma_val = (sum(closes[-long_w:]) / long_w) if len(closes) >= long_w else None

    # Consecutive trading days strictly above (+) or below (-) rolling MA
    streak = 0
    for offset in range(1, len(ma_series) + 1):
        c_i = closes[-offset]
        m_i = ma_series[-offset]
        if c_i > m_i:
            if streak < 0:
                break
            streak += 1
        elif c_i < m_i:
            if streak > 0:
                break
            streak -= 1
        else:
            break

    # Strict full w-day prior Donchian channel breakout (`>` / `<` avoids flat-price false positives)
    prior_high = max(highs[-(w + 1) : -1])
    prior_low = min(lows[-(w + 1) : -1])
    win_high = max(highs[-w:])
    win_low = min(lows[-w:])
    if close > prior_high:
        breakout_state = "new_high"
    elif close < prior_low:
        breakout_state = "new_low"
    else:
        breakout_state = "inside"
    span_w = win_high - win_low
    range_pos_pct = ((close - win_low) / span_w * 100.0) if span_w > 0 else 50.0

    # Kaufman w-day Efficiency Ratio (0..1)
    net_move = abs(closes[-1] - closes[-(w + 1)])
    path_move = sum(abs(closes[i] - closes[i - 1]) for i in range(len(closes) - w, len(closes)))
    efficiency_ratio = (net_move / path_move) if path_move > 0 else 0.0

    # Simple w-day mean True Range (SMA-TR) and consistent price-unit ATR distance
    trs: list[float] = []
    for i in range(len(closes) - w, len(closes)):
        tr = max(
            highs[i] - lows[i],
            abs(highs[i] - closes[i - 1]),
            abs(lows[i] - closes[i - 1]),
        )
        trs.append(tr)
    atr_val = (sum(trs) / len(trs)) if trs else 0.0
    atr_pct = (atr_val / close * 100.0) if close > 0 else 0.0
    dist_ma_in_atr = ((close - ma_val) / atr_val) if atr_val > 0 else 0.0

    # Continuous-contract roll gap detector (open jump >= 4.5% vs prior close within last w bars)
    roll_gap_dates: list[str] = []
    for i in range(len(closes) - w, len(closes)):
        if closes[i - 1] > 0 and abs(opens[i] - closes[i - 1]) / closes[i - 1] >= 0.045:
            roll_gap_dates.append(dates[i])

    # Volume heat vs prior w-day mean (strictly nullable: never coerce missing volume to 0)
    vol_latest = vols[-1]
    prior_vols = [v for v in vols[-(w + 1) : -1] if v is not None and v > 0]
    vol_ma: float | None = (sum(prior_vols) / len(prior_vols)) if prior_vols else None
    vol_ratio: float | None = (
        (vol_latest / vol_ma)
        if (vol_latest is not None and vol_ma is not None and vol_ma > 0)
        else None
    )

    # Open Interest heat (strictly nullable: never coerce missing OI to 0)
    oi_latest = ois[-1]
    oi_prev1 = ois[-2]
    oi_prev5 = ois[-6] if len(ois) >= 6 else None
    oi_chg_1d_pct: float | None = (
        ((oi_latest - oi_prev1) / oi_prev1 * 100.0)
        if (oi_latest is not None and oi_prev1 is not None and oi_prev1 > 0)
        else None
    )
    oi_chg_5d_pct: float | None = (
        ((oi_latest - oi_prev5) / oi_prev5 * 100.0)
        if (oi_latest is not None and oi_prev5 is not None and oi_prev5 > 0)
        else None
    )
    oi_hist = [x for x in ois[-60:] if x is not None and x > 0]
    oi_sample_days = len(oi_hist)
    oi_pct_rank: float | None = (
        (sum(1 for x in oi_hist if x <= oi_latest) / oi_sample_days * 100.0)
        if (oi_latest is not None and oi_sample_days >= 5)
        else None
    )

    # Bidirectional MA-trend Classification (strictly symmetric between bull and bear)
    if close > ma_val and (dist_ma_pct >= 0.75 or ma_slope_5d_pct >= 0.30) and (ma_slope_5d_pct > 0.0 or streak >= 2):
        direction = "bull"
        direction_zh = "偏多趋势"
    elif close < ma_val and (dist_ma_pct <= -0.75 or ma_slope_5d_pct <= -0.30) and (ma_slope_5d_pct < 0.0 or streak <= -2):
        direction = "bear"
        direction_zh = "偏空趋势"
    else:
        direction = "neutral"
        direction_zh = f"{w}日线震荡"

    # Counter-trend MA test detector
    testing_ma_counter = (
        (direction == "bull" and dist_ma_pct < 1.0 and ret_1d_pct <= -0.8)
        or (direction == "bear" and dist_ma_pct > -1.0 and ret_1d_pct >= 0.8)
    )

    # Objective volume & total open-interest state label (no unobservable active-side attribution)
    if vol_ratio is None and (oi_latest is None or oi_chg_5d_pct is None):
        flow_label = "量仓缺失(仅看均线)"
    elif oi_latest is None or oi_chg_5d_pct is None:
        flow_label = "持仓缺失(仅看量价)"
    elif direction == "bull":
        if oi_chg_5d_pct >= 2.0 and vol_ratio is not None and vol_ratio >= 1.05:
            flow_label = "顺势增仓放量"
        elif oi_chg_5d_pct >= 2.0:
            flow_label = "顺势稳步增仓"
        elif oi_chg_5d_pct <= -2.0:
            flow_label = "减仓反弹"
        else:
            flow_label = "常规量仓"
    elif direction == "bear":
        if oi_chg_5d_pct >= 2.0 and vol_ratio is not None and vol_ratio >= 1.05:
            flow_label = "顺势增仓放量"
        elif oi_chg_5d_pct >= 2.0:
            flow_label = "顺势稳步增仓"
        elif oi_chg_5d_pct <= -2.0:
            flow_label = "减仓回调"
        else:
            flow_label = "常规量仓"
    else:
        flow_label = "放量分歧" if (vol_ratio is not None and vol_ratio >= 1.25) else "缩量盘整"

    # Trend stage & rhythm observation (strictly analytical, zero trade directives)
    if direction == "neutral":
        stage_note = f"价格紧贴 {w} 日线反复拉锯，等待有效突破与斜率确认"
    elif testing_ma_counter:
        stage_note = f"短期反抽/回踩紧贴 {w} 日线，正测试均线强弱分界"
    elif abs(dist_ma_pct) >= 7.0 or abs(dist_ma_in_atr) >= 2.8:
        stage_note = f"偏离 {w} 日线偏大，短期防回踩/反抽波动，留意向 {w} 日线靠拢节奏"
    elif 1 <= abs(streak) <= 4 and abs(dist_ma_pct) <= 4.0:
        stage_note = f"刚确立/回踩 {w} 日线附近，处于中长线趋势早期观察窗"
    else:
        stage_note = f"沿 {w} 日线稳步延伸，以 {w} 日线作为趋势强弱分界观察"

    # Long-term alignment (short MA vs long MA)
    long_ma_aligned = False
    if long_ma_val is not None:
        long_ma_aligned = (direction == "bull" and ma_val > long_ma_val) or (
            direction == "bear" and ma_val < long_ma_val
        )

    # Transparent bidirectional scoring (0..93 before fundamental catalyst bonus 0..7)
    trend_score = 0.0
    if direction in {"bull", "bear"}:
        trend_score += 13.0
        aligned_slope = ma_slope_5d_pct if direction == "bull" else -ma_slope_5d_pct
        if aligned_slope > 0:
            trend_score += min(11.0, aligned_slope * 3.2)
        if long_ma_aligned:
            trend_score += 7.0
        trend_score += min(13.0, efficiency_ratio * 17.0)
        abs_dist = abs(dist_ma_pct)
        if 1.5 <= abs_dist <= 8.5:
            trend_score += 5.0
        elif abs_dist >= 1.0:
            trend_score += 2.5
        if abs(streak) >= 10:
            trend_score += 5.0
        elif abs(streak) >= 5:
            trend_score += 3.0
        if (direction == "bull" and breakout_state == "new_high") or (
            direction == "bear" and breakout_state == "new_low"
        ):
            trend_score += 5.0
        elif (direction == "bull" and range_pos_pct >= 75.0) or (
            direction == "bear" and range_pos_pct <= 25.0
        ):
            trend_score += 3.0
    else:
        trend_score += min(8.0, efficiency_ratio * 10.0)

    heat_score = 0.0
    if vol_ratio is not None:
        heat_score += min(12.0, max(0.0, (vol_ratio - 0.65) * 11.0))
    if oi_chg_5d_pct is not None:
        if oi_chg_5d_pct > 0:
            heat_score += min(12.0, oi_chg_5d_pct * 1.15)
        elif abs(oi_chg_5d_pct) >= 4.0:
            heat_score += 4.0
    if oi_pct_rank is not None:
        heat_score += (oi_pct_rank / 100.0) * 5.0
    if flow_label == "顺势增仓放量":
        heat_score += 5.0
    elif flow_label == "顺势稳步增仓":
        heat_score += 2.5

    exhaustion_penalty = 5.0 if abs(dist_ma_pct) > 12.0 else 0.0
    ma_test_penalty = 6.0 if testing_ma_counter else 0.0
    base_score = max(0.0, min(93.0, round(trend_score + heat_score - exhaustion_penalty - ma_test_penalty, 1)))

    return {
        "symbol": spec.symbol,
        "name_zh": spec.name_zh,
        "exchange": spec.exchange,
        "sector": spec.sector,
        "sector_zh": spec.sector_zh,
        "unit": spec.unit,
        "price_decimals": spec.price_decimals,
        "ma_window": w,
        "long_ma_window": long_w,
        "trade_date": latest["date"],
        "is_stale_date": False,
        "close": round(close, spec.price_decimals),
        "ret_1d_pct": round(ret_1d_pct, 2),
        "ret_5d_pct": round(ret_5d_pct, 2),
        "ret_window_pct": round(ret_window_pct, 2),
        "ma_value": round(ma_val, spec.price_decimals),
        "long_ma_value": round(long_ma_val, spec.price_decimals) if long_ma_val is not None else None,
        "long_ma_aligned": long_ma_aligned,
        "dist_ma_pct": round(dist_ma_pct, 2),
        "ma_slope_5d_pct": round(ma_slope_5d_pct, 2),
        "streak_vs_ma": int(streak),
        "breakout_state": breakout_state,
        "range_pos_pct": round(range_pos_pct, 1),
        "efficiency_ratio": round(efficiency_ratio, 2),
        "atr_method": f"SMA_TR_{w}",
        "atr_pct": round(atr_pct, 2),
        "dist_ma_in_atr": round(dist_ma_in_atr, 2),
        "vol_latest": int(vol_latest) if vol_latest is not None else None,
        "vol_ma": int(vol_ma) if vol_ma is not None else None,
        "vol_ratio": round(vol_ratio, 2) if vol_ratio is not None else None,
        "oi_latest": int(oi_latest) if oi_latest is not None else None,
        "oi_chg_1d_pct": round(oi_chg_1d_pct, 2) if oi_chg_1d_pct is not None else None,
        "oi_chg_5d_pct": round(oi_chg_5d_pct, 2) if oi_chg_5d_pct is not None else None,
        "oi_pct_rank": round(oi_pct_rank, 1) if oi_pct_rank is not None else None,
        "oi_sample_days": int(oi_sample_days),
        "direction": direction,
        "direction_zh": direction_zh,
        "flow_label": flow_label,
        "stage_note": stage_note,
        "roll_gap_dates": roll_gap_dates,
        "trend_score": round(trend_score, 1),
        "heat_score": round(heat_score, 1),
        "base_score": base_score,
        "composite_score": base_score,
        "fundamentals": [],
    }


def _sanitize_external_headline(text: str, *, max_len: int = 96) -> str | None:
    """Scrub control characters/newlines and drop headlines containing imperative trade directives."""
    cleaned = _CONTROL_CHARS_RE.sub(" ", text or "")
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if not cleaned:
        return None
    compact = re.sub(r"\s+", "", cleaned)
    if _TRADE_DIRECTIVE_RE.search(compact):
        return None
    return cleaned[:max_len].rstrip("。；;，, ")


def _extract_relevant_snippet(
    title: str,
    text: str,
    matched_keywords: list[str],
    *,
    max_len: int = 96,
) -> str | None:
    """Prefer the title when it directly mentions the matched commodity; else extract the exact matching clause."""
    t_clean = re.sub(r"\s+", " ", _CONTROL_CHARS_RE.sub(" ", title or "")).strip()
    body_clean = re.sub(r"\s+", " ", _CONTROL_CHARS_RE.sub(" ", text or "")).strip()
    kws_l = [k.lower() for k in matched_keywords if k]

    # Special case: multi-metal LME inventory bullets ("伦敦金属交易所（LME）：铝库存..., 镍库存减少5076吨")
    src_lme = body_clean or t_clean
    if "lme" in src_lme.lower() and "库存" in src_lme and "：" in src_lme:
        _, _, rest = src_lme.partition("：")
        for seg in re.split(r"[，,；;。]+", rest):
            seg_c = seg.strip()
            if seg_c and any(k in seg_c.lower() for k in kws_l):
                return _sanitize_external_headline(f"LME {seg_c}", max_len=max_len)

    if t_clean and any(k in t_clean.lower() for k in kws_l):
        return _sanitize_external_headline(t_clean, max_len=max_len)

    if body_clean:
        clauses = [c.strip() for c in re.split(r"[。；;！？\n]+", body_clean) if c.strip()]
        for clause in clauses:
            cl = clause.lower()
            if any(k in cl for k in kws_l):
                return _sanitize_external_headline(clause, max_len=max_len)
    return _sanitize_external_headline(t_clean or body_clean, max_len=max_len)


def _match_news_to_instruments(
    news_items: list[dict[str, Any]],
    symbols: list[str],
) -> dict[str, list[dict[str, Any]]]:
    matched: dict[str, list[dict[str, Any]]] = {s: [] for s in symbols}
    seen_per_sym: dict[str, set[str]] = {s: set() for s in symbols}

    for item in news_items:
        title = str(item.get("title") or "")
        text = str(item.get("text") or "")
        blob = f"{title} {text}"
        blob_l = blob.lower()
        title_l = title.lower()

        # Global corporate-equity & US-equity/ETF digest filter (preserves central-bank "逆回购")
        if _CORP_BUYBACK_RE.search(blob) or any(noise in blob_l for noise in _GLOBAL_NOISE_TERMS):
            continue

        # Skip pure futures-session quote roundups that carry no supply/demand/inventory/policy signal
        is_price_echo = any(pe in blob_l for pe in _PRICE_ECHO_TERMS)
        has_fund_signal = any(fs in blob_l for fs in _FUNDAMENTAL_SIGNAL_TERMS)
        if is_price_echo and not has_fund_signal:
            continue

        norm_fp_src = re.sub(r"[\s，。；：、！？【】\[\]()（）\"'“”]+", "", (title or text)[:100]).lower()
        fp = hashlib.sha256(norm_fp_src.encode("utf-8", "ignore")).hexdigest()[:16]

        for sym in symbols:
            spec = CN_FUTURES_CATALOG.get(sym)
            if spec is None:
                continue
            if any(ex.lower() in blob_l for ex in spec.exclude_keywords):
                continue

            primary_hits = [kw for kw in spec.keywords if kw.lower() in blob_l]
            macro_hits = [kw for kw in spec.macro_keywords if kw.lower() in blob_l] if not primary_hits else []
            if not primary_hits and not macro_hits:
                continue

            hits = primary_hits or macro_hits
            match_tier = "primary" if primary_hits else "macro"
            title_hit = any(kw.lower() in title_l for kw in hits)

            # Macro proxies require either a title match or an explicit fundamental/policy signal
            if match_tier == "macro" and not (title_hit or has_fund_signal):
                continue

            if fp in seen_per_sym[sym]:
                continue

            display_snippet = _extract_relevant_snippet(title, text, hits)
            if not display_snippet:
                continue
            seen_per_sym[sym].add(fp)
            matched[sym].append(
                {
                    "source": item["source"],
                    "published_at": item["published_at"],
                    "published_sort_key": str(item.get("published_sort_key") or item.get("published_utc") or ""),
                    "date_only": bool(item.get("date_only", False)),
                    "title": display_snippet,
                    "url": item.get("url") or "",
                    "matched_keywords": hits[:3],
                    "match_tier": match_tier,
                    "title_hit": title_hit,
                }
            )

    for sym in symbols:
        matched[sym].sort(
            key=lambda x: (
                1 if x["match_tier"] == "primary" else 0,
                1 if x["title_hit"] else 0,
                x.get("published_sort_key") or "",
            ),
            reverse=True,
        )
    return matched


async def fetch_cn_commodity_fundamentals_async(
    *,
    timeout_seconds: float = 12.0,
    overall_timeout_seconds: float = 20.0,
    lookback_hours: int = 72,
) -> tuple[list[dict[str, Any]], list[str], int]:
    """Fetch fresh public Chinese commodity & macro fundamental flashes strictly via SafeAsyncTransport.

    Returns `(items, errors, successful_source_count)` so callers distinguish valid empty results
    from schema/network failures.
    License scope: `internal_research_only` (small-team internal research; not for public redistribution).
    """
    eff_hours = max(12, int(lookback_hours))
    cutoff_utc = datetime.now(timezone.utc) - timedelta(hours=eff_hours)
    items: list[dict[str, Any]] = []
    errors: list[str] = []
    ok_sources: list[str] = []
    global_sem = _get_outbound_semaphore()

    async def _run_all() -> None:
        async with create_safe_async_client(timeout=timeout_seconds) as cli:
            async def _fetch_wscn() -> None:
                url = "https://api-one-wscn.awtmt.com/apiv1/content/lives?channel=commodity-channel&limit=80"
                async with global_sem:
                    try:
                        r = await safe_async_request(cli, "GET", url)
                        if r.status_code != 200:
                            errors.append(f"WSCN:HTTP_{r.status_code}")
                            return
                        payload = r.json()
                        data = payload.get("data") if isinstance(payload, dict) else None
                        raw_items = data.get("items") if isinstance(data, dict) else None
                        if not isinstance(raw_items, list):
                            errors.append("WSCN:SCHEMA_ERROR")
                            return
                        ok_sources.append("WSCN")
                        for entry in raw_items:
                            if not isinstance(entry, dict):
                                continue
                            ts_val = int(entry.get("display_time") or 0)
                            if ts_val <= 0:
                                continue
                            dt_utc = datetime.fromtimestamp(ts_val, tz=timezone.utc)
                            if dt_utc < cutoff_utc:
                                continue
                            txt = re.sub(r"\s+", " ", str(entry.get("content_text") or "")).strip()
                            title = re.sub(r"\s+", " ", str(entry.get("title") or "")).strip() or txt[:72]
                            if not txt:
                                continue
                            items.append(
                                {
                                    "source": "华尔街见闻·商品频道",
                                    "published_at": dt_utc.astimezone(_SHANGHAI_TZ).strftime("%m-%d %H:%M"),
                                    "published_utc": dt_utc.isoformat(),
                                    "published_sort_key": dt_utc.isoformat(),
                                    "date_only": False,
                                    "title": title[:120],
                                    "text": txt[:260],
                                    "url": str(entry.get("uri") or "https://wallstreetcn.com/live/commodities"),
                                }
                            )
                    except Exception as exc:
                        logger.warning("WSCN fetch failed: %s: %s", type(exc).__name__, redact_secrets(str(exc))[:160])
                        errors.append("WSCN:FETCH_ERROR")

            async def _fetch_sina_zhibo(tag_id: int, label: str, code_prefix: str, page_size: int) -> None:
                url = f"https://zhibo.sina.com.cn/api/zhibo/feed?page=1&page_size={page_size}&zhibo_id=152&tag_id={tag_id}&dire=f&dpc=1"
                async with global_sem:
                    try:
                        r = await safe_async_request(cli, "GET", url, headers={"Referer": "https://finance.sina.com.cn/"})
                        if r.status_code != 200:
                            errors.append(f"{code_prefix}:HTTP_{r.status_code}")
                            return
                        payload = r.json()
                        res = payload.get("result") if isinstance(payload, dict) else None
                        data = res.get("data") if isinstance(res, dict) else None
                        feed = data.get("feed") if isinstance(data, dict) else None
                        lst = feed.get("list") if isinstance(feed, dict) else None
                        if not isinstance(lst, list):
                            errors.append(f"{code_prefix}:SCHEMA_ERROR")
                            return
                        ok_sources.append(code_prefix)
                        for entry in lst:
                            if not isinstance(entry, dict):
                                continue
                            raw_ts = str(entry.get("create_time") or "").strip()
                            try:
                                dt_local = datetime.strptime(raw_ts, "%Y-%m-%d %H:%M:%S").replace(tzinfo=_SHANGHAI_TZ)
                                dt_utc = dt_local.astimezone(timezone.utc)
                            except ValueError:
                                continue
                            if dt_utc < cutoff_utc:
                                continue
                            txt = re.sub(r"\s+", " ", str(entry.get("rich_text") or "")).strip()
                            if not txt:
                                continue
                            items.append(
                                {
                                    "source": label,
                                    "published_at": dt_local.strftime("%m-%d %H:%M"),
                                    "published_utc": dt_utc.isoformat(),
                                    "published_sort_key": dt_utc.isoformat(),
                                    "date_only": False,
                                    "title": txt[:75],
                                    "text": txt[:260],
                                    "url": str(entry.get("docurl") or "https://finance.sina.com.cn/7x24/"),
                                }
                            )
                    except Exception as exc:
                        logger.warning("%s fetch failed: %s: %s", code_prefix, type(exc).__name__, redact_secrets(str(exc))[:160])
                        errors.append(f"{code_prefix}:FETCH_ERROR")

            async def _fetch_sina_futuremarket_page() -> None:
                url = "https://finance.sina.com.cn/futuremarket/"
                async with global_sem:
                    try:
                        r = await safe_async_request(cli, "GET", url, headers={"Referer": "https://finance.sina.com.cn/"})
                        if r.status_code != 200:
                            errors.append(f"SINA_FUTUREMARKET:HTTP_{r.status_code}")
                            return
                        if "<html" not in r.text[:2000].lower() and "futuremarket" not in r.text[:4000].lower():
                            errors.append("SINA_FUTUREMARKET:SCHEMA_ERROR")
                            return
                        ok_sources.append("SINA_FUTUREMARKET")
                        today_local = datetime.now(_SHANGHAI_TZ).date()
                        lookback_days = max(1, math.ceil(eff_hours / 24.0))
                        valid_dates = {
                            (today_local - timedelta(days=d)).isoformat()
                            for d in range(0, lookback_days)
                        }
                        for link, title in _FUTUREMARKET_LINK_RE.findall(r.text):
                            m_date = re.search(r"/(20\d{2}-\d{2}-\d{2})/", link)
                            if not m_date or m_date.group(1) not in valid_dates:
                                continue
                            d_iso = m_date.group(1)
                            t_clean = re.sub(r"\s+", " ", title).strip()
                            if len(t_clean) < 6:
                                continue
                            items.append(
                                {
                                    "source": "新浪期货·行业/研报",
                                    "published_at": d_iso[5:],
                                    "published_utc": "",
                                    "published_sort_key": f"{d_iso}T00:00:00+00:00",
                                    "date_only": True,
                                    "title": t_clean[:100],
                                    "text": t_clean[:180],
                                    "url": link,
                                }
                            )
                    except Exception as exc:
                        logger.warning("SinaFuturemarket fetch failed: %s: %s", type(exc).__name__, redact_secrets(str(exc))[:160])
                        errors.append("SINA_FUTUREMARKET:FETCH_ERROR")

            await asyncio.gather(
                _fetch_wscn(),
                _fetch_sina_zhibo(0, "新浪财经7x24", "SINA_7X24", 100),
                _fetch_sina_zhibo(5, "新浪7x24·市场", "SINA_7X24_MKT", 40),
                _fetch_sina_zhibo(7, "新浪7x24·央行", "SINA_7X24_CB", 20),
                _fetch_sina_futuremarket_page(),
            )

    try:
        await asyncio.wait_for(_run_all(), timeout=max(2.0, eff_deadline))
    except asyncio.TimeoutError:
        errors.append("FUNDAMENTALS:OVERALL_TIMEOUT")

    source_rank = {
        "华尔街见闻·商品频道": 3,
        "新浪期货·行业/研报": 3,
        "新浪7x24·央行": 2,
        "新浪7x24·市场": 1,
        "新浪财经7x24": 0,
    }
    items.sort(
        key=lambda x: (source_rank.get(str(x.get("source") or ""), 0), str(x.get("published_sort_key") or "")),
        reverse=True,
    )
    return items, errors, len(ok_sources)


def rank_hot_trend_instruments(
    metrics_list: list[dict[str, Any]],
    fundamentals_by_symbol: dict[str, list[dict[str, Any]]] | None = None,
    *,
    top_n: int = 5,
    as_of_date: date | None = None,
    max_stale_calendar_days: int = 10,
) -> dict[str, Any]:
    """Combine MA trend + trading heat + matched fundamentals to pick Top-N hot bidirectional instruments.

    Freshness invariants:
    - Any symbol lagging behind `reference_trade_date` is excluded from today's Top-N ranking and
      placed into `stale_symbols` for explicit disclosure.
    - If even `reference_trade_date` is older than `max_stale_calendar_days` relative to `as_of_date`,
      the entire pool is marked `all_data_stale=True` and excluded from today's Top-N ranking.

    Sort rule: descending by `composite_score`; ties prefer clear directional trends (`bull`/`bear`)
    over `neutral`, then larger `abs(dist_ma_pct)`.
    """
    ref_today = as_of_date or datetime.now(_SHANGHAI_TZ).date()
    fmap = fundamentals_by_symbol or {}
    # Strictly require valid ISO trade_date <= ref_today (reject empty/malformed/future dates)
    valid_metrics: list[tuple[date, dict[str, Any]]] = []
    for m in metrics_list:
        t_str = str(m.get("trade_date") or "").strip()
        if not t_str:
            continue
        try:
            t_dt = date.fromisoformat(t_str)
        except ValueError:
            continue
        if t_dt > ref_today:
            continue
        valid_metrics.append((t_dt, m))

    ref_dt_max = max((t_dt for t_dt, _ in valid_metrics), default=None)
    reference_trade_date = ref_dt_max.isoformat() if ref_dt_max is not None else ""
    all_data_stale = bool(
        ref_dt_max is not None and (ref_today - ref_dt_max).days > max(1, int(max_stale_calendar_days))
    )

    fresh_enriched: list[dict[str, Any]] = []
    stale_enriched: list[dict[str, Any]] = []

    for t_dt, m in valid_metrics:
        row = dict(m)
        sym = str(row["symbol"])
        row["trade_date"] = t_dt.isoformat()
        is_stale = all_data_stale or bool(ref_dt_max is not None and t_dt < ref_dt_max)
        row["is_stale_date"] = is_stale

        f_items = list(fmap.get(sym) or [])[:3]
        primary_cnt = sum(1 for x in f_items if x.get("match_tier", "primary") == "primary")
        if primary_cnt >= 2:
            f_bonus = 7.0
        elif primary_cnt == 1:
            f_bonus = 4.5
        elif f_items:
            f_bonus = 2.5
        else:
            f_bonus = 0.0
        row["fundamentals"] = f_items
        row["fundamental_bonus"] = f_bonus
        row["composite_score"] = round(min(100.0, float(row["base_score"]) + f_bonus), 1)
        if is_stale:
            stale_enriched.append(row)
        else:
            fresh_enriched.append(row)

    # Sort fresh instruments descending by composite_score first; ties prefer bull/bear over neutral
    fresh_enriched.sort(
        key=lambda x: (
            float(x["composite_score"]),
            1 if x["direction"] in {"bull", "bear"} else 0,
            abs(float(x["dist_ma_pct"])),
        ),
        reverse=True,
    )

    k = max(1, min(int(top_n), len(fresh_enriched))) if fresh_enriched else 0
    top_picks = fresh_enriched[:k]
    others = fresh_enriched[k:]

    bull_cnt = sum(1 for x in fresh_enriched if x["direction"] == "bull")
    bear_cnt = sum(1 for x in fresh_enriched if x["direction"] == "bear")
    neut_cnt = sum(1 for x in fresh_enriched if x["direction"] == "neutral")

    overall_judgment = _build_hot_trend_overall_judgment(
        fresh_enriched=fresh_enriched,
        top_picks=top_picks,
        bull_cnt=bull_cnt,
        bear_cnt=bear_cnt,
        neut_cnt=neut_cnt,
        all_data_stale=all_data_stale,
        trade_date=reference_trade_date,
    )

    return {
        "trade_date": reference_trade_date,
        "all_data_stale": all_data_stale,
        "stale_symbols": [
            {
                "symbol": str(x["symbol"]),
                "name_zh": str(x.get("name_zh") or x["symbol"]),
                "trade_date": str(x.get("trade_date") or ""),
                "close": x.get("close"),
                "direction": x.get("direction"),
            }
            for x in stale_enriched
        ],
        "total_monitored": len(fresh_enriched),
        "summary_counts": {"bull": bull_cnt, "bear": bear_cnt, "neutral": neut_cnt},
        "overall_judgment": overall_judgment,
        "top_picks": top_picks,
        "watchlist_rest": others,
        "all_ranked": fresh_enriched,
    }


def _build_hot_trend_overall_judgment(
    *,
    fresh_enriched: list[dict[str, Any]],
    top_picks: list[dict[str, Any]],
    bull_cnt: int,
    bear_cnt: int,
    neut_cnt: int,
    all_data_stale: bool,
    trade_date: str,
) -> dict[str, str]:
    """Deterministic overall market regime & trend synthesis for 20-day MA medium/long-term research (zero directives)."""
    total = len(fresh_enriched)
    if total == 0:
        if all_data_stale:
            return {
                "regime": "stale",
                "headline": f"行情数据已过期（仅至 {trade_date}），暂停盘面总体判断",
                "summary": "当前全部品种日K落后于有效交易日窗口，不输出趋势结论，请核查行情源更新。",
                "strategy_focus": "等待最新有效收盘日K恢复后再评估 20 日均线趋势结构。",
            }
        return {
            "regime": "unavailable",
            "headline": "有效日K数据不足，暂无法形成盘面总体判断",
            "summary": "当前监控池缺少有效日K行情样本，暂不形成多空主线结论。",
            "strategy_focus": "待行情采集恢复后再评估趋势流畅度与量仓结构。",
        }

    aligned_cnt = sum(1 for x in fresh_enriched if x.get("long_ma_aligned"))
    bull_top = [x for x in fresh_enriched if x["direction"] == "bull"][:3]
    bear_top = [x for x in fresh_enriched if x["direction"] == "bear"][:3]
    bull_names = "、".join(f"{x['name_zh']}({x['composite_score']:.0f}分)" for x in bull_top)
    bear_names = "、".join(f"{x['name_zh']}({x['composite_score']:.0f}分)" for x in bear_top)

    if bull_cnt >= bear_cnt + 2 and (bull_cnt / total) >= 0.45:
        regime = "bull_dominant"
        regime_zh = "偏多趋势占优"
    elif bear_cnt >= bull_cnt + 2 and (bear_cnt / total) >= 0.45:
        regime = "bear_dominant"
        regime_zh = "偏空趋势主导"
    elif bull_cnt >= 2 and bear_cnt >= 2:
        regime = "two_way_divergence"
        regime_zh = "多空双向分化"
    else:
        regime = "range_bound"
        regime_zh = "整体震荡整固"

    lead_parts: list[str] = []
    if bull_names:
        lead_parts.append(f"偏多主线：{bull_names}")
    if bear_names:
        lead_parts.append(f"偏空主线：{bear_names}")
    lead_clause = "；".join(lead_parts) if lead_parts else "各品种均贴近均线震荡，暂未出现高热度单边主线"

    high_er = [
        x for x in top_picks
        if x["direction"] in {"bull", "bear"} and float(x.get("efficiency_ratio") or 0.0) >= 0.35
    ]
    focus_names = "、".join(x["name_zh"] for x in high_er[:3])
    if focus_names:
        strategy_focus = (
            f"20日均线中长线视角：{focus_names} 趋势流畅度较高且量仓结构相对清晰，适合纳入主线持续观察；"
            "其余贴近均线或流畅度偏低品种以防震荡反复为主。"
        )
    else:
        strategy_focus = (
            "20日均线中长线视角：当前监控池趋势流畅度整体偏平，宜耐心观察均线斜率与增仓突破确认，减少震荡区间频繁切换。"
        )

    headline = f"总体判断：{regime_zh}（多{bull_cnt}/空{bear_cnt}/震荡{neut_cnt}，均线共振 {aligned_cnt}/{total}）"
    summary = f"{lead_clause}。"
    return {
        "regime": regime,
        "headline": headline,
        "summary": summary,
        "strategy_focus": strategy_focus,
    }


def _fmt_price(val: float, decimals: int) -> str:
    return f"{val:,.{decimals}f}" if decimals > 0 else f"{val:,.0f}"


def _fmt_signed(val: float) -> str:
    return f"+{val:.2f}%" if val > 0 else f"{val:.2f}%"


def _fmt_oi_wan(oi: int) -> str:
    return f"{oi / 10000.0:.1f}万手" if oi >= 10000 else f"{oi}手"


def render_wechat_daily_brief(
    ranked: dict[str, Any],
    *,
    ma_window: int = 20,
    top_n: int = 5,
    fetch_errors: list[dict[str, str]] | None = None,
    fundamentals_status: FundamentalsStatusKind = "ok",
    news_errors: list[str] | None = None,
    license_policy: LicensePolicy = CN_FUTURES_MARKET_LICENSE_POLICY,
) -> str:
    """Render a clean, phone-friendly WeChat daily briefing for a small internal trend-trading team."""
    if not license_policy.allows("display"):
        raise PermissionError("Market brief display blocked by license policy")

    trade_date = ranked.get("trade_date") or datetime.now(_SHANGHAI_TZ).date().isoformat()
    counts = ranked.get("summary_counts") or {}
    top_picks = ranked.get("top_picks") or []
    rest = ranked.get("watchlist_rest") or []
    stale_syms = ranked.get("stale_symbols") or []

    lines: list[str] = [
        f"【ARGUS 大宗趋势与热度日报｜{trade_date}】",
        f"周期基准：{ma_window}日均线中长线双向趋势（1–2月持仓视角）",
        f"监控池 {ranked.get('total_monitored', 0)} 品种：偏多 {counts.get('bull', 0)} ｜ 偏空 {counts.get('bear', 0)} ｜ 震荡 {counts.get('neutral', 0)}",
    ]

    if not top_picks:
        lines.append("")
        if ranked.get("all_data_stale"):
            lines.append(f"⚠ 全部品种最新日K均已过期（最新仅至 {trade_date}），已暂停生成当日 Top 排行，请核查行情源更新。")
        else:
            lines.append("⚠ 当前未能获取到有效日K行情数据，暂无法生成 Top 品种排行，请稍后重试。")
    else:
        oj = ranked.get("overall_judgment") or {}
        if oj.get("headline"):
            lines.append("")
            lines.append("━━ 总体盘面判断与趋势主线 ━━")
            lines.append(f"• {oj['headline']}")
            if oj.get("summary"):
                lines.append(f"• 主线结构：{oj['summary']}")
            if oj.get("strategy_focus"):
                lines.append(f"• {oj['strategy_focus']}")
        lines.append("")
        lines.append(f"━━ 今日 Top {len(top_picks)} 热门强势品种（多空双向） ━━")

    for idx, item in enumerate(top_picks, start=1):
        dec = int(item.get("price_decimals", 0))
        d_tag = "【偏多↑】" if item["direction"] == "bull" else ("【偏空↓】" if item["direction"] == "bear" else "【震荡↔】")
        stk = int(item["streak_vs_ma"])
        stk_txt = f"连续{stk}日站上MA{ma_window}" if stk > 0 else (f"连续{abs(stk)}日压在MA{ma_window}下" if stk < 0 else f"贴近MA{ma_window}")
        brk_txt = (
            f" · 创{ma_window}日新高"
            if item["breakout_state"] == "new_high"
            else (f" · 创{ma_window}日新低" if item["breakout_state"] == "new_low" else "")
        )
        long_w = int(item.get("long_ma_window") or 60)
        ma_long_txt = f"｜MA{ma_window}/MA{long_w}同向共振" if item.get("long_ma_aligned") else ""
        stale_tag = f" [数据截至{str(item.get('trade_date') or '')[5:]}]" if item.get("is_stale_date") else ""

        lines.append(
            f"\n{idx}. {d_tag}{item['name_zh']}({item['symbol']}/{item['exchange']}){stale_tag} · 综合热度 {item['composite_score']:.0f}/100"
        )
        lines.append(
            f"   • 价与{ma_window}日线：收 {_fmt_price(item['close'], dec)}（日{_fmt_signed(item['ret_1d_pct'])} / {ma_window}日{_fmt_signed(item['ret_window_pct'])}）｜"
            f"MA{ma_window} {_fmt_price(item['ma_value'], dec)}（偏离{_fmt_signed(item['dist_ma_pct'])}，斜率{_fmt_signed(item['ma_slope_5d_pct'])}，{stk_txt}{brk_txt}{ma_long_txt}，流畅度ER {item['efficiency_ratio']:.2f}）"
        )

        # Sample-accurate OI heat formatting (never fabricate 0 or 60d rank when missing)
        if item.get("oi_latest") is None:
            oi_clause = "持仓数据缺失"
        else:
            oi_parts: list[str] = []
            if item.get("oi_chg_1d_pct") is not None:
                oi_parts.append(f"日{_fmt_signed(item['oi_chg_1d_pct'])}")
            if item.get("oi_chg_5d_pct") is not None:
                oi_parts.append(f"5日{_fmt_signed(item['oi_chg_5d_pct'])}")
            if item.get("oi_pct_rank") is not None:
                oi_parts.append(f"{item['oi_sample_days']}日分位 {item['oi_pct_rank']:.0f}%")
            oi_detail = f"（{' / '.join(oi_parts)}）" if oi_parts else ""
            oi_clause = f"持仓 {_fmt_oi_wan(item['oi_latest'])}{oi_detail}"

        vol_txt = f"量比 {item['vol_ratio']:.2f}x" if item.get("vol_ratio") is not None else "成交量缺失"
        lines.append(
            f"   • 交易热度：{vol_txt}｜{oi_clause} → {item['flow_label']}"
        )

        f_list = item.get("fundamentals") or []
        if f_list:
            f_bits = [f"[{f['published_at']} {f['source']}] {f['title']}" for f in f_list[:2]]
            lines.append("   • 公开基本面：" + "；".join(f_bits))
        elif fundamentals_status == "disabled":
            lines.append("   • 公开基本面：已关闭公开快讯抓取，当前仅展示均线与量仓结构")
        elif fundamentals_status == "fetch_failed":
            lines.append("   • 公开基本面：公开快讯源暂不可用（获取失败），当前仅展示均线与量仓结构")
        elif fundamentals_status == "partial":
            lines.append("   • 公开基本面：部分快讯源异常，已抓取源中暂未匹配到该品种独立重磅公告")
        else:
            lines.append("   • 公开基本面：近72h公开快讯未见该品种独立重磅公告，当前以量仓与均线趋势结构为主")

        gap_note = (
            f"；注意主连近期存在换月/大幅跳空日期({','.join(item['roll_gap_dates'][-2:])})，请核对主力合约"
            if item.get("roll_gap_dates")
            else ""
        )
        lines.append(
            f"   • 趋势观察：{item['stage_note']}（MA{ma_window} 参考位 {_fmt_price(item['ma_value'], dec)}{gap_note}）"
        )

    if rest:
        lines.append("")
        lines.append(f"━━ 其余 {len(rest)} 个监控品种速览 ━━")
        for item in rest:
            dec = int(item.get("price_decimals", 0))
            icon = "↑" if item["direction"] == "bull" else ("↓" if item["direction"] == "bear" else "↔")
            vol_txt = f"量比{item['vol_ratio']:.2f}x" if item.get("vol_ratio") is not None else "量缺失"
            oi5_txt = f"5日仓{_fmt_signed(item['oi_chg_5d_pct'])}" if item.get("oi_chg_5d_pct") is not None else "持仓缺失"
            stale_tag = f"[{str(item.get('trade_date') or '')[5:]}]" if item.get("is_stale_date") else ""
            lines.append(
                f"• {icon} {item['name_zh']}({item['symbol']}){stale_tag} 收{_fmt_price(item['close'], dec)}({_fmt_signed(item['ret_1d_pct'])})"
                f"｜偏MA{ma_window} {_fmt_signed(item['dist_ma_pct'])}｜{vol_txt}｜{oi5_txt}｜{item['flow_label']}({item['composite_score']:.0f}分)"
            )

    future_bars = ranked.get("future_bars_dropped") or []
    future_syms = ranked.get("future_rejected_symbols") or []
    if future_bars or future_syms:
        lines.append("")
        parts: list[str] = []
        for fb in future_bars[:6]:
            parts.append(f"{fb['name_zh']}({fb['symbol']}:{','.join(fb['dropped_dates'][-2:])})")
        for fs in future_syms[:6]:
            parts.append(f"{fs['name_zh']}({fs['symbol']}:整品剔除/{fs['trade_date']})")
        lines.append(f"⚠ 异常未来K线已剔除：{'、'.join(parts)}")

    if stale_syms:
        lines.append("")
        stale_desc = "、".join(f"{s['name_zh']}({s['symbol']}截至{s['trade_date'][5:]})" for s in stale_syms[:8])
        lines.append(f"⚠ 交易日落后品种（未计入当日排行）：{stale_desc}")

    if fetch_errors:
        lines.append("")
        err_desc = ", ".join(f"{e['symbol']}:{e.get('code') or e.get('error', 'ERROR')}" for e in fetch_errors[:8])
        lines.append(f"⚠ 行情降级提示：{err_desc}")

    if news_errors and fundamentals_status in {"partial", "fetch_failed"}:
        lines.append(f"⚠ 快讯源降级提示：{', '.join(news_errors[:5])}")

    lines.append("")
    lines.append("注：行情基于国内主力连续合约日K确定性计算（换月可能产生跳空，下单前请对照当前主力合约）；基本面来自公开快讯并带时间出处。本简报仅限授权 5 人以内内部趋势研究参考，严禁对外公开分发，不构成自动交易或仓位指令。")
    return "\n".join(lines)


async def generate_cn_futures_wechat_brief_async(
    *,
    symbols: list[str] | None = None,
    ma_window: int = 20,
    top_n: int = 5,
    include_fundamentals: bool = True,
    bars_override: dict[str, list[dict[str, Any]]] | None = None,
    news_override: list[dict[str, Any]] | None = None,
    news_errors_override: list[str] | None = None,
    as_of_date: date | None = None,
    max_stale_calendar_days: int = 10,
    license_policy: LicensePolicy = CN_FUTURES_MARKET_LICENSE_POLICY,
) -> dict[str, Any]:
    """End-to-end live generator: fetch bars + fundamentals -> deterministic MA/heat ranking -> WeChat text."""
    if not license_policy.allows("display"):
        raise PermissionError("CN futures market brief blocked by license policy")

    target_syms = validate_and_normalize_symbols(symbols)

    if bars_override is not None:
        bars_map, bar_errors = bars_override, []
    else:
        bars_map, bar_errors = await fetch_cn_futures_daily_bars_async(target_syms, defer_future_date_check=True)

    if not include_fundamentals:
        raw_news, news_errors = [], []
        fundamentals_status: FundamentalsStatusKind = "disabled"
    elif news_override is not None:
        raw_news = list(news_override)
        news_errors = list(news_errors_override or [])
        if news_errors and not raw_news:
            fundamentals_status = "fetch_failed"
        elif news_errors:
            fundamentals_status = "partial"
        else:
            fundamentals_status = "ok"
    else:
        fetched = await fetch_cn_commodity_fundamentals_async()
        if len(fetched) == 3:
            raw_news, news_errors, ok_sources = fetched
        else:
            raw_news, news_errors = fetched  # type: ignore[misc]
            ok_sources = 0 if (news_errors and not raw_news) else 1
        if ok_sources == 0:
            fundamentals_status = "fetch_failed"
        elif news_errors:
            fundamentals_status = "partial"
        else:
            fundamentals_status = "ok"

    err_syms = {e["symbol"] for e in bar_errors}
    max_dt = as_of_date if as_of_date is not None else datetime.now(_SHANGHAI_TZ).date()
    metrics_list: list[dict[str, Any]] = []
    for sym in target_syms:
        spec = CN_FUTURES_CATALOG[sym]
        m = compute_trend_heat_metrics(spec, bars_map.get(sym) or [], ma_window=ma_window, max_trade_date=max_dt)
        if m is not None:
            metrics_list.append(m)
        elif sym not in err_syms:
            bar_errors.append(
                {
                    "symbol": sym,
                    "code": "INSUFFICIENT_BARS",
                    "error": "INSUFFICIENT_BARS",
                }
            )

    fundamentals_by_sym = _match_news_to_instruments(raw_news, target_syms) if include_fundamentals else {s: [] for s in target_syms}
    ranked = rank_hot_trend_instruments(
        metrics_list,
        fundamentals_by_sym,
        top_n=top_n,
        as_of_date=as_of_date,
        max_stale_calendar_days=max_stale_calendar_days,
    )
    wechat_text = render_wechat_daily_brief(
        ranked,
        ma_window=ma_window,
        top_n=top_n,
        fetch_errors=bar_errors,
        fundamentals_status=fundamentals_status,
        news_errors=news_errors,
        license_policy=license_policy,
    )

    return {
        "trade_date": ranked["trade_date"],
        "ma_window": int(ma_window),
        "top_n": int(top_n),
        "license_scope": license_policy.license_class,
        "allow_public_redistribution": bool(license_policy.allow_export),
        "fundamentals_status": fundamentals_status,
        "ranked": ranked,
        "wechat_text": wechat_text,
        "bar_errors": bar_errors,
        "news_errors": news_errors,
        "raw_news_count": len(raw_news),
    }


# ---------------------------------------------------------------------------
# Phase 2B: Multi-Horizon (Short 5d / Medium 20d / Long 60d) Variety & Sector
# Bidirectional Strength Ranking Engine
# ---------------------------------------------------------------------------

def _signed_tanh_scale(val: float, scale: float) -> float:
    """Strictly odd (-100, +100) volatility-normalized mapping; guarantees exact bull/bear symmetry."""
    if scale <= 0.0 or not math.isfinite(val):
        return 0.0
    return 100.0 * math.tanh(val / scale)


def _channel_position_signed(close: float, highs: list[float], lows: list[float], window: int) -> float:
    """Signed position inside window high-low channel in [-100, +100] (0 when completely flat)."""
    w_hi = max(highs[-window:])
    w_lo = min(lows[-window:])
    span = w_hi - w_lo
    if span <= 1e-12:
        return 0.0
    pct = (close - w_lo) / span
    return max(-100.0, min(100.0, (pct * 2.0 - 1.0) * 100.0))


def _fmt_signed_score(val: float | None) -> str:
    if val is None:
        return "—"
    return f"+{val:.1f}" if val > 0 else f"{val:.1f}"


def compute_multi_horizon_strength(
    spec: FuturesInstrumentSpec,
    bars: list[dict[str, Any]],
    *,
    short_weight: float = 0.25,
    medium_weight: float = 0.45,
    long_weight: float = 0.30,
    max_trade_date: date | None = None,
) -> dict[str, Any] | None:
    """Deterministically compute ATR-normalized Short(5d) / Medium(20d) / Long(60d) signed strength.

    - All horizon scores and composite `strength_score` are strictly symmetric in `[-100, +100]`:
      positive (`+`) = bullish strength, negative (`-`) = bearish strength.
    - Volatility normalization via 20-day simple mean True Range (`SMA_TR_20`) makes high-vol
      and low-vol commodities directly comparable across varieties and sectors.
    - Requires >= 26 sanitized daily bars (short+medium); >= 70 bars enables full 60d long horizon.
    """
    dropped_future: list[str] = []
    clean_bars = _sanitize_bars(bars, max_trade_date=max_trade_date, dropped_future_dates=dropped_future)
    if len(clean_bars) < 26:
        return None

    w_s = float(short_weight)
    w_m = float(medium_weight)
    w_l = float(long_weight)
    if any((not math.isfinite(x) or x <= 0.0) for x in (w_s, w_m, w_l)):
        raise ValueError("Horizon weights must be finite positive numbers")

    closes = [float(b["close"]) for b in clean_bars]
    highs = [float(b["high"]) for b in clean_bars]
    lows = [float(b["low"]) for b in clean_bars]
    opens = [float(b["open"]) for b in clean_bars]
    vols: list[float | None] = [b.get("volume") for b in clean_bars]
    ois: list[float | None] = [b.get("open_interest") for b in clean_bars]
    dates = [str(b["date"]) for b in clean_bars]

    latest = clean_bars[-1]
    close = closes[-1]
    prev_close = closes[-2]
    ret_1d_pct = ((close - prev_close) / prev_close * 100.0) if prev_close > 0 else 0.0
    ret_5d_pct = ((close - closes[-6]) / closes[-6] * 100.0) if closes[-6] > 0 else 0.0
    ret_20d_pct = ((close - closes[-21]) / closes[-21] * 100.0) if closes[-21] > 0 else 0.0
    ret_60d_pct: float | None = (
        ((close - closes[-61]) / closes[-61] * 100.0)
        if len(closes) >= 61 and closes[-61] > 0
        else None
    )

    # Shared volatility denominator: 20-day simple mean True Range (SMA_TR_20)
    trs: list[float] = []
    for i in range(len(closes) - 20, len(closes)):
        tr = max(
            highs[i] - lows[i],
            abs(highs[i] - closes[i - 1]),
            abs(lows[i] - closes[i - 1]),
        )
        trs.append(tr)
    atr20 = sum(trs) / len(trs) if trs else 0.0
    atr20_pct = (atr20 / close * 100.0) if close > 0 else 0.0

    # --- Short horizon (5-day) ---
    ma5 = sum(closes[-5:]) / 5.0
    ma5_prev3 = sum(closes[-8:-3]) / 5.0
    dist_ma5_pct = ((close - ma5) / ma5 * 100.0) if ma5 > 0 else 0.0
    if atr20 > 1e-12:
        ret_5d_atr = (close - closes[-6]) / (atr20 * math.sqrt(5.0))
        dist_ma5_atr = (close - ma5) / atr20
        slope_ma5_atr = (ma5 - ma5_prev3) / (atr20 * math.sqrt(3.0))
    else:
        ret_5d_atr = dist_ma5_atr = slope_ma5_atr = 0.0
    pos_5d = _channel_position_signed(close, highs, lows, 5)
    short_strength = (
        0.40 * _signed_tanh_scale(ret_5d_atr, 1.8)
        + 0.25 * _signed_tanh_scale(dist_ma5_atr, 1.4)
        + 0.20 * _signed_tanh_scale(slope_ma5_atr, 1.4)
        + 0.15 * pos_5d
    )

    # --- Medium horizon (20-day) ---
    ma20 = sum(closes[-20:]) / 20.0
    ma20_prev5 = sum(closes[-25:-5]) / 20.0
    dist_ma20_pct = ((close - ma20) / ma20 * 100.0) if ma20 > 0 else 0.0
    ma20_slope_5d_pct = ((ma20 - ma20_prev5) / ma20_prev5 * 100.0) if ma20_prev5 > 0 else 0.0
    net_20 = close - closes[-21]
    path_20 = sum(abs(closes[i] - closes[i - 1]) for i in range(len(closes) - 20, len(closes)))
    signed_er_20 = ((net_20 / path_20) * 100.0) if path_20 > 1e-12 else 0.0
    if atr20 > 1e-12:
        ret_20d_atr = net_20 / (atr20 * math.sqrt(20.0))
        dist_ma20_atr = (close - ma20) / atr20
        slope_ma20_atr = (ma20 - ma20_prev5) / (atr20 * math.sqrt(5.0))
    else:
        ret_20d_atr = dist_ma20_atr = slope_ma20_atr = 0.0
    pos_20d = _channel_position_signed(close, highs, lows, 20)
    medium_strength = (
        0.30 * _signed_tanh_scale(ret_20d_atr, 1.8)
        + 0.25 * _signed_tanh_scale(dist_ma20_atr, 2.2)
        + 0.20 * _signed_tanh_scale(slope_ma20_atr, 1.2)
        + 0.15 * signed_er_20
        + 0.10 * pos_20d
    )

    # --- Long horizon (60-day, requires >= 70 bars for exact 10-day MA60 slope) ---
    long_horizon_ready = len(closes) >= 70
    ma60: float | None = None
    dist_ma60_pct: float | None = None
    long_strength: float | None = None
    if long_horizon_ready:
        ma60 = sum(closes[-60:]) / 60.0
        ma60_prev10 = sum(closes[-70:-10]) / 60.0
        dist_ma60_pct = ((close - ma60) / ma60 * 100.0) if ma60 > 0 else 0.0
        if atr20 > 1e-12:
            ret_60d_atr = (close - closes[-61]) / (atr20 * math.sqrt(60.0))
            dist_ma60_atr = (close - ma60) / atr20
            slope_ma60_atr = (ma60 - ma60_prev10) / (atr20 * math.sqrt(10.0))
            ma_spread_atr = (ma20 - ma60) / atr20
        else:
            ret_60d_atr = dist_ma60_atr = slope_ma60_atr = ma_spread_atr = 0.0
        pos_60d = _channel_position_signed(close, highs, lows, 60)
        long_strength = (
            0.25 * _signed_tanh_scale(ret_60d_atr, 1.8)
            + 0.25 * _signed_tanh_scale(dist_ma60_atr, 3.2)
            + 0.20 * _signed_tanh_scale(slope_ma60_atr, 1.2)
            + 0.20 * _signed_tanh_scale(ma_spread_atr, 2.2)
            + 0.10 * pos_60d
        )

    # Composite signed multi-horizon strength in [-100, +100]
    if long_strength is not None:
        w_sum = w_s + w_m + w_l
        strength_score = (w_s * short_strength + w_m * medium_strength + w_l * long_strength) / w_sum
        eff_weights = {
            "short": round(w_s / w_sum, 3),
            "medium": round(w_m / w_sum, 3),
            "long": round(w_l / w_sum, 3),
        }
    else:
        w_sum = w_s + w_m
        strength_score = (w_s * short_strength + w_m * medium_strength) / w_sum
        eff_weights = {
            "short": round(w_s / w_sum, 3),
            "medium": round(w_m / w_sum, 3),
            "long": 0.0,
        }

    # Directional classification (deadband +-5.0 avoids flat tickers distorting bull/bear rankings)
    if strength_score >= 5.0:
        strength_direction = "bull"
        strength_direction_zh = "多头强势"
    elif strength_score <= -5.0:
        strength_direction = "bear"
        strength_direction_zh = "空头强势"
    else:
        strength_direction = "neutral"
        strength_direction_zh = "多空震荡"

    # Multi-horizon resonance state
    thr = 15.0
    if long_strength is not None:
        if short_strength >= thr and medium_strength >= thr and long_strength >= thr:
            resonance_state, resonance_zh = "bull_all_aligned", "短中长多头共振"
        elif short_strength <= -thr and medium_strength <= -thr and long_strength <= -thr:
            resonance_state, resonance_zh = "bear_all_aligned", "短中长空头共振"
        elif medium_strength >= thr and long_strength >= thr and short_strength < 0.0:
            resonance_state, resonance_zh = "bull_pullback", "中长偏多·短线回踩"
        elif medium_strength <= -thr and long_strength <= -thr and short_strength > 0.0:
            resonance_state, resonance_zh = "bear_bounce", "中长偏空·短线反抽"
        elif medium_strength >= thr and long_strength >= thr:
            resonance_state, resonance_zh = "bull_ml_aligned", "中长多头延续·短线温和"
        elif medium_strength <= -thr and long_strength <= -thr:
            resonance_state, resonance_zh = "bear_ml_aligned", "中长空头延续·短线温和"
        elif short_strength >= thr and medium_strength < thr:
            resonance_state, resonance_zh = "short_turning_bull", "短线转强·中长待确认"
        elif short_strength <= -thr and medium_strength > -thr:
            resonance_state, resonance_zh = "short_turning_bear", "短线转弱·中长待确认"
        else:
            resonance_state, resonance_zh = "mixed", "多周期分化震荡"
    else:
        if short_strength >= thr and medium_strength >= thr:
            resonance_state, resonance_zh = "bull_sm_aligned", "短中多头共振(长周期样本不足)"
        elif short_strength <= -thr and medium_strength <= -thr:
            resonance_state, resonance_zh = "bear_sm_aligned", "短中空头共振(长周期样本不足)"
        else:
            resonance_state, resonance_zh = "mixed", "多周期分化震荡"

    # Nullable volume & OI context
    vol_latest = vols[-1]
    prior_vols = [v for v in vols[-21:-1] if v is not None and v > 0]
    vol_ma20 = (sum(prior_vols) / len(prior_vols)) if prior_vols else None
    vol_ratio = (
        (vol_latest / vol_ma20)
        if (vol_latest is not None and vol_ma20 is not None and vol_ma20 > 0)
        else None
    )

    oi_latest = ois[-1]
    oi_prev5 = ois[-6] if len(ois) >= 6 else None
    oi_chg_5d_pct: float | None = (
        ((oi_latest - oi_prev5) / oi_prev5 * 100.0)
        if (oi_latest is not None and oi_prev5 is not None and oi_prev5 > 0)
        else None
    )

    # Continuous-contract roll gap awareness across 20d and 60d windows
    roll_gap_dates_20d: list[str] = []
    roll_gap_dates_60d: list[str] = []
    start_60 = max(1, len(closes) - 60)
    start_20 = max(1, len(closes) - 20)
    for i in range(start_60, len(closes)):
        if closes[i - 1] > 0 and abs(opens[i] - closes[i - 1]) / closes[i - 1] >= 0.045:
            roll_gap_dates_60d.append(dates[i])
            if i >= start_20:
                roll_gap_dates_20d.append(dates[i])

    return {
        "symbol": spec.symbol,
        "name_zh": spec.name_zh,
        "exchange": spec.exchange,
        "sector": spec.sector,
        "sector_zh": spec.sector_zh,
        "unit": spec.unit,
        "price_decimals": spec.price_decimals,
        "is_watchlist_14": bool(spec.default_selected),
        "trade_date": latest["date"],
        "is_stale_date": False,
        "close": round(close, spec.price_decimals),
        "ret_1d_pct": round(ret_1d_pct, 2),
        "ret_5d_pct": round(ret_5d_pct, 2),
        "ret_20d_pct": round(ret_20d_pct, 2),
        "ret_60d_pct": round(ret_60d_pct, 2) if ret_60d_pct is not None else None,
        "ma5": round(ma5, spec.price_decimals),
        "ma20": round(ma20, spec.price_decimals),
        "ma60": round(ma60, spec.price_decimals) if ma60 is not None else None,
        "dist_ma5_pct": round(dist_ma5_pct, 2),
        "dist_ma20_pct": round(dist_ma20_pct, 2),
        "dist_ma60_pct": round(dist_ma60_pct, 2) if dist_ma60_pct is not None else None,
        "ma20_slope_5d_pct": round(ma20_slope_5d_pct, 2),
        "atr20_pct": round(atr20_pct, 2),
        "short_strength": round(short_strength, 1),
        "medium_strength": round(medium_strength, 1),
        "long_strength": round(long_strength, 1) if long_strength is not None else None,
        "long_horizon_ready": long_horizon_ready,
        "strength_score": round(strength_score, 1),
        "abs_strength": round(abs(strength_score), 1),
        # Internal unrounded precision retained for exact sector aggregation & deterministic sorting
        "_raw_short": short_strength,
        "_raw_medium": medium_strength,
        "_raw_long": long_strength,
        "_raw_strength": strength_score,
        "_raw_dist_ma20": dist_ma20_pct,
        "weights_applied": eff_weights,
        "strength_direction": strength_direction,
        "strength_direction_zh": strength_direction_zh,
        "resonance_state": resonance_state,
        "resonance_zh": resonance_zh,
        "vol_ratio": round(vol_ratio, 2) if vol_ratio is not None else None,
        "oi_latest": int(oi_latest) if oi_latest is not None else None,
        "oi_chg_5d_pct": round(oi_chg_5d_pct, 2) if oi_chg_5d_pct is not None else None,
        "roll_gap_dates_20d": roll_gap_dates_20d,
        "roll_gap_dates_60d": roll_gap_dates_60d,
        "future_bar_dates_dropped": sorted(dropped_future),
    }


def _raw_val(row: dict[str, Any], raw_key: str, fallback_key: str) -> float:
    v = row.get(raw_key)
    return float(v) if v is not None else float(row[fallback_key])


def _variety_bull_sort_key(x: dict[str, Any]) -> tuple[float, float, float, str]:
    """Deterministic bull sort key: highest unrounded strength/medium/dist_ma20 first, symbol ascending tie-break."""
    return (
        -_raw_val(x, "_raw_strength", "strength_score"),
        -_raw_val(x, "_raw_medium", "medium_strength"),
        -_raw_val(x, "_raw_dist_ma20", "dist_ma20_pct"),
        str(x["symbol"]),
    )


def _variety_bear_sort_key(x: dict[str, Any]) -> tuple[float, float, float, str]:
    """Deterministic bear sort key: most negative unrounded strength/medium/dist_ma20 first, symbol ascending tie-break."""
    return (
        _raw_val(x, "_raw_strength", "strength_score"),
        _raw_val(x, "_raw_medium", "medium_strength"),
        _raw_val(x, "_raw_dist_ma20", "dist_ma20_pct"),
        str(x["symbol"]),
    )


def _sector_bull_sort_key(x: dict[str, Any]) -> tuple[float, float, float, str]:
    return (
        -float(x["_raw_composite"]),
        -float(x["_raw_breadth"]),
        -float(x["_raw_medium"]),
        str(x["sector"]),
    )


def _sector_bear_sort_key(x: dict[str, Any]) -> tuple[float, float, float, str]:
    return (
        float(x["_raw_composite"]),
        float(x["_raw_breadth"]),
        float(x["_raw_medium"]),
        str(x["sector"]),
    )


def _strip_internal_fields(row: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in row.items() if not k.startswith("_raw_")}


def rank_sectors_and_varieties_multi_horizon(
    strength_rows: list[dict[str, Any]],
    *,
    top_n_per_direction: int = 10,
    as_of_date: date | None = None,
    max_stale_calendar_days: int = 10,
    configured_counts_by_sector: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Rank domestic futures varieties and sectors by short/medium/long strength in both bull and bear directions.

    Invariants:
    - Strictly rejects any future trade dates (`> as_of_date`).
    - All classification, sorting, and sector aggregation use exact unrounded floats; rounding happens
      only on the final public output fields so variety and sector direction thresholds (`±5.0`) stay
      100% consistent.
    - `leader_bull` / `leader_bear` are chosen strictly from `bull` / `bear` members using the identical
      deterministic variety sort keys (including `symbol` tie-breaker).
    """
    ref_today = as_of_date or datetime.now(_SHANGHAI_TZ).date()

    # Strictly require valid ISO trade_date <= ref_today (reject empty/malformed/future dates)
    valid_rows: list[tuple[date, dict[str, Any]]] = []
    future_rejected: list[dict[str, str]] = []
    future_bars_dropped: list[dict[str, Any]] = []
    for raw in strength_rows:
        t_str = str(raw.get("trade_date") or "").strip()
        if not t_str:
            continue
        try:
            t_dt = date.fromisoformat(t_str)
        except ValueError:
            continue
        if t_dt > ref_today:
            future_rejected.append(
                {
                    "symbol": str(raw.get("symbol") or ""),
                    "name_zh": str(raw.get("name_zh") or ""),
                    "trade_date": t_dt.isoformat(),
                }
            )
            continue
        dropped = list(raw.get("future_bar_dates_dropped") or [])
        if dropped:
            future_bars_dropped.append(
                {
                    "symbol": str(raw.get("symbol") or ""),
                    "name_zh": str(raw.get("name_zh") or raw.get("symbol") or ""),
                    "dropped_dates": dropped,
                }
            )
        valid_rows.append((t_dt, raw))

    ref_dt_max = max((t_dt for t_dt, _ in valid_rows), default=None)
    reference_trade_date = ref_dt_max.isoformat() if ref_dt_max is not None else ""
    all_data_stale = bool(
        ref_dt_max is not None and (ref_today - ref_dt_max).days > max(1, int(max_stale_calendar_days))
    )

    fresh_rows: list[dict[str, Any]] = []
    stale_rows: list[dict[str, Any]] = []
    for t_dt, raw in valid_rows:
        row = dict(raw)
        row["trade_date"] = t_dt.isoformat()
        is_stale = all_data_stale or bool(ref_dt_max is not None and t_dt < ref_dt_max)
        row["is_stale_date"] = is_stale
        if is_stale:
            stale_rows.append(row)
        else:
            fresh_rows.append(row)

    # --- 1. Bidirectional variety rankings (only fresh varieties, exact unrounded sort keys) ---
    bull_all = [r for r in fresh_rows if r["strength_direction"] == "bull"]
    bear_all = [r for r in fresh_rows if r["strength_direction"] == "bear"]
    neutral_all = [r for r in fresh_rows if r["strength_direction"] == "neutral"]

    bull_all.sort(key=_variety_bull_sort_key)
    bear_all.sort(key=_variety_bear_sort_key)
    neutral_all.sort(key=_variety_bull_sort_key)

    for rank_i, row in enumerate(bull_all, start=1):
        row["direction_rank"] = rank_i
    for rank_i, row in enumerate(bear_all, start=1):
        row["direction_rank"] = rank_i
    for row in neutral_all:
        row["direction_rank"] = None

    # --- 2. Bidirectional sector rankings (only fresh varieties, exact unrounded aggregation) ---
    by_sector: dict[str, list[dict[str, Any]]] = {}
    for row in fresh_rows:
        by_sector.setdefault(str(row["sector"]), []).append(row)

    sector_rows: list[dict[str, Any]] = []
    cfg_counts = configured_counts_by_sector or {}
    for sec_id, members in by_sector.items():
        n = len(members)
        short_avg = sum(_raw_val(m, "_raw_short", "short_strength") for m in members) / n
        med_avg = sum(_raw_val(m, "_raw_medium", "medium_strength") for m in members) / n
        long_vals = [
            float(m["_raw_long"]) if m.get("_raw_long") is not None else float(m["long_strength"])
            for m in members
            if m.get("long_strength") is not None
        ]
        long_avg: float | None = (sum(long_vals) / len(long_vals)) if long_vals else None
        comp_avg = sum(_raw_val(m, "_raw_strength", "strength_score") for m in members) / n

        bull_members = sorted([m for m in members if m["strength_direction"] == "bull"], key=_variety_bull_sort_key)
        bear_members = sorted([m for m in members if m["strength_direction"] == "bear"], key=_variety_bear_sort_key)
        b_cnt = len(bull_members)
        s_cnt = len(bear_members)
        u_cnt = n - b_cnt - s_cnt
        breadth_pct = (b_cnt - s_cnt) / n * 100.0
        res_bull = sum(1 for m in members if m["resonance_state"] == "bull_all_aligned")
        res_bear = sum(1 for m in members if m["resonance_state"] == "bear_all_aligned")

        if comp_avg >= 5.0:
            sec_dir, sec_dir_zh = "bull", "多头强势板块"
        elif comp_avg <= -5.0:
            sec_dir, sec_dir_zh = "bear", "空头强势板块"
        else:
            sec_dir, sec_dir_zh = "neutral", "震荡分化板块"

        members_ordered = sorted(members, key=_variety_bull_sort_key)
        leader_bull = (
            {
                "symbol": bull_members[0]["symbol"],
                "name_zh": bull_members[0]["name_zh"],
                "strength_score": bull_members[0]["strength_score"],
            }
            if bull_members
            else None
        )
        leader_bear = (
            {
                "symbol": bear_members[0]["symbol"],
                "name_zh": bear_members[0]["name_zh"],
                "strength_score": bear_members[0]["strength_score"],
            }
            if bear_members
            else None
        )

        sector_rows.append(
            {
                "sector": sec_id,
                "sector_zh": CN_FUTURES_SECTORS.get(sec_id, str(members[0].get("sector_zh") or sec_id)),
                "member_count": n,
                "configured_count": int(cfg_counts.get(sec_id, n)),
                "long_horizon_member_count": len(long_vals),
                "short_strength": round(short_avg, 1),
                "medium_strength": round(med_avg, 1),
                "long_strength": round(long_avg, 1) if long_avg is not None else None,
                "composite_strength": round(comp_avg, 1),
                "abs_strength": round(abs(comp_avg), 1),
                "_raw_composite": comp_avg,
                "_raw_medium": med_avg,
                "_raw_breadth": breadth_pct,
                "direction": sec_dir,
                "direction_zh": sec_dir_zh,
                "bull_count": b_cnt,
                "bear_count": s_cnt,
                "neutral_count": u_cnt,
                "breadth_pct": round(breadth_pct, 1),
                "resonance_bull_count": res_bull,
                "resonance_bear_count": res_bear,
                "leader_bull": leader_bull,
                "leader_bear": leader_bear,
                "members": [m["symbol"] for m in members_ordered],
            }
        )

    sector_bull = sorted([s for s in sector_rows if s["direction"] == "bull"], key=_sector_bull_sort_key)
    sector_bear = sorted([s for s in sector_rows if s["direction"] == "bear"], key=_sector_bear_sort_key)
    sector_neutral = sorted([s for s in sector_rows if s["direction"] == "neutral"], key=_sector_bull_sort_key)
    sector_all = sorted(sector_rows, key=_sector_bull_sort_key)

    for idx, sec in enumerate(sector_bull, start=1):
        sec["direction_rank"] = idx
    for idx, sec in enumerate(sector_bear, start=1):
        sec["direction_rank"] = idx
    for sec in sector_neutral:
        sec["direction_rank"] = None

    # Strip internal _raw_* precision keys before emitting final DTOs
    bull_all_pub = [_strip_internal_fields(r) for r in bull_all]
    bear_all_pub = [_strip_internal_fields(r) for r in bear_all]
    neutral_all_pub = [_strip_internal_fields(r) for r in neutral_all]
    k = max(1, int(top_n_per_direction))
    variety_bull_top = bull_all_pub[:k]
    variety_bear_top = bear_all_pub[:k]

    wl14_rows = [
        _strip_internal_fields(r)
        for r in sorted([r for r in fresh_rows if r.get("is_watchlist_14")], key=_variety_bull_sort_key)
    ]
    res_bull_total = sum(1 for r in fresh_rows if r["resonance_state"] == "bull_all_aligned")
    res_bear_total = sum(1 for r in fresh_rows if r["resonance_state"] == "bear_all_aligned")
    long_ready_total = sum(1 for r in fresh_rows if r.get("long_horizon_ready"))

    sec_bull_pub = [_strip_internal_fields(s) for s in sector_bull]
    sec_bear_pub = [_strip_internal_fields(s) for s in sector_bear]
    sec_neut_pub = [_strip_internal_fields(s) for s in sector_neutral]
    sec_all_pub = [_strip_internal_fields(s) for s in sector_all]
    overall_strength_judgment = _build_strength_ranking_overall_judgment(
        total_monitored=len(fresh_rows),
        bull_count=len(bull_all_pub),
        bear_count=len(bear_all_pub),
        neutral_count=len(neutral_all_pub),
        res_bull_total=res_bull_total,
        res_bear_total=res_bear_total,
        sector_bull=sec_bull_pub,
        sector_bear=sec_bear_pub,
        variety_bull_top=variety_bull_top,
        variety_bear_top=variety_bear_top,
        all_data_stale=all_data_stale,
        trade_date=reference_trade_date,
    )

    return {
        "trade_date": reference_trade_date,
        "all_data_stale": all_data_stale,
        "stale_symbols": [
            {
                "symbol": str(x["symbol"]),
                "name_zh": str(x.get("name_zh") or x["symbol"]),
                "sector_zh": str(x.get("sector_zh") or ""),
                "trade_date": str(x.get("trade_date") or ""),
            }
            for x in stale_rows
        ],
        "future_rejected_symbols": future_rejected,
        "future_bars_dropped": future_bars_dropped,
        "total_monitored": len(fresh_rows),
        "long_horizon_ready_count": long_ready_total,
        "total_sectors": len(sector_rows),
        "summary_counts": {
            "bull": len(bull_all_pub),
            "bear": len(bear_all_pub),
            "neutral": len(neutral_all_pub),
            "resonance_bull": res_bull_total,
            "resonance_bear": res_bear_total,
        },
        "overall_judgment": overall_strength_judgment,
        "sector_bull_ranking": sec_bull_pub,
        "sector_bear_ranking": sec_bear_pub,
        "sector_neutral": sec_neut_pub,
        "sector_all_ranking": sec_all_pub,
        "variety_bull_ranking": variety_bull_top,
        "variety_bear_ranking": variety_bear_top,
        "variety_bull_all": bull_all_pub,
        "variety_bear_all": bear_all_pub,
        "variety_neutral": neutral_all_pub,
        "watchlist_14_snapshot": wl14_rows,
    }


def _build_strength_ranking_overall_judgment(
    *,
    total_monitored: int,
    bull_count: int,
    bear_count: int,
    neutral_count: int,
    res_bull_total: int,
    res_bear_total: int,
    sector_bull: list[dict[str, Any]],
    sector_bear: list[dict[str, Any]],
    variety_bull_top: list[dict[str, Any]],
    variety_bear_top: list[dict[str, Any]],
    all_data_stale: bool,
    trade_date: str,
) -> dict[str, str]:
    """Deterministic cross-sector multi-horizon market strength judgment (zero trade directives)."""
    if total_monitored == 0:
        if all_data_stale:
            return {
                "regime": "stale",
                "headline": f"行情数据已过期（仅至 {trade_date}），暂停全市场强弱总体判断",
                "summary": "全部内盘日K均落后于当前交易日窗口，已暂停输出强弱主线判断。",
                "strategy_focus": "请核查行情源更新后再重新生成短中长周期强弱排名。",
            }
        return {
            "regime": "unavailable",
            "headline": "有效内盘日K不足，暂无法生成总体强弱判断",
            "summary": "当前未获取到有效内盘日K行情样本。",
            "strategy_focus": "请稍后重试获取行情。",
        }

    bull_ratio = bull_count / total_monitored
    bear_ratio = bear_count / total_monitored
    if bull_count >= bear_count + 3 and bull_ratio >= 0.40:
        regime = "bull_dominant"
        regime_zh = "多头广度占优"
    elif bear_count >= bull_count + 3 and bear_ratio >= 0.40:
        regime = "bear_dominant"
        regime_zh = "空头广度占优"
    elif bull_count >= 3 and bear_count >= 3:
        regime = "two_way_divergence"
        regime_zh = "多空双向分化"
    else:
        regime = "range_bound"
        regime_zh = "全市场震荡均衡"

    parts: list[str] = []
    if sector_bull:
        s_txt = "、".join(f"{s['sector_zh']}({_fmt_signed_score(s['composite_strength'])})" for s in sector_bull[:2])
        v_txt = f"，领涨品种 {variety_bull_top[0]['name_zh']}({_fmt_signed_score(variety_bull_top[0]['strength_score'])})" if variety_bull_top else ""
        parts.append(f"多头主线板块：{s_txt}{v_txt}")
    if sector_bear:
        s_txt = "、".join(f"{s['sector_zh']}({_fmt_signed_score(s['composite_strength'])})" for s in sector_bear[:2])
        v_txt = f"，领跌品种 {variety_bear_top[0]['name_zh']}({_fmt_signed_score(variety_bear_top[0]['strength_score'])})" if variety_bear_top else ""
        parts.append(f"空头主线板块：{s_txt}{v_txt}")
    summary = "；".join(parts) + "。" if parts else "各板块综合分均处于震荡区间，尚未形成显著单边板块聚集。"

    res_total = res_bull_total + res_bear_total
    if res_total > 0:
        strategy_focus = (
            f"短中长周期共振视角：全市场共 {res_total} 个品种呈三周期同向共振（多{res_bull_total}/空{res_bear_total}），"
            "中长线趋势研究可优先聚焦板块与品种方向一致、且三周期共振的头部主线，对短强长弱或震荡板块保持观察。"
        )
    else:
        strategy_focus = (
            "短中长周期共振视角：当前缺少三周期完全同向共振品种，市场偏结构性轮动，宜关注中期(20日)与长期(60日)斜率是否逐步对齐。"
        )

    headline = f"总体判断：{regime_zh}（多头 {bull_count} / 空头 {bear_count} / 震荡 {neutral_count}，三周期共振多{res_bull_total}/空{res_bear_total}）"
    return {
        "regime": regime,
        "headline": headline,
        "summary": summary,
        "strategy_focus": strategy_focus,
    }


def render_wechat_strength_ranking(
    ranked: dict[str, Any],
    *,
    scope: Literal["all_domestic", "watchlist_14", "custom"] = "all_domestic",
    top_n_per_direction: int = 10,
    weights: tuple[float, float, float] = (0.25, 0.45, 0.30),
    fetch_errors: list[dict[str, str]] | None = None,
    include_watchlist_14_highlight: bool = True,
    license_policy: LicensePolicy = CN_FUTURES_MARKET_LICENSE_POLICY,
) -> str:
    """Render a phone-friendly WeChat daily multi-horizon variety & sector strength ranking (bull & bear)."""
    if not license_policy.allows("display"):
        raise PermissionError("CN futures strength ranking display blocked by license policy")

    trade_date = ranked.get("trade_date") or datetime.now(_SHANGHAI_TZ).date().isoformat()
    counts = ranked.get("summary_counts") or {}
    stale_syms = ranked.get("stale_symbols") or []
    w_sum = sum(weights) or 1.0
    ws_p, wm_p, wl_p = round(weights[0] / w_sum * 100), round(weights[1] / w_sum * 100), round(weights[2] / w_sum * 100)
    total_mon = int(ranked.get("total_monitored") or 0)
    long_ready = int(ranked.get("long_horizon_ready_count", total_mon))

    weight_line = f"模型口径：ATR波动率标准化｜短(5日){ws_p}% + 中(20日){wm_p}% + 长(60日){wl_p}%（未舍入阈值 ±5.0 划分多空）"
    if total_mon > 0 and long_ready < total_mon:
        sm_sum = (weights[0] + weights[1]) or 1.0
        sm_s = round(weights[0] / sm_sum * 100)
        sm_m = round(weights[1] / sm_sum * 100)
        weight_line += f"；长周期有效样本 {long_ready}/{total_mon}（短历史品种自动重归一化为短{sm_s}%/中{sm_m}%）"

    lines: list[str] = [
        f"【ARGUS 内盘期货短中长周期强弱与板块排名｜{trade_date}】",
        weight_line,
        f"有效内盘 {total_mon} 品种 / {ranked.get('total_sectors', 0)} 板块："
        f"多头强势 {counts.get('bull', 0)}（三周期共振 {counts.get('resonance_bull', 0)}）｜"
        f"空头强势 {counts.get('bear', 0)}（三周期共振 {counts.get('resonance_bear', 0)}）｜"
        f"震荡 {counts.get('neutral', 0)}",
    ]

    if total_mon == 0:
        lines.append("")
        if ranked.get("all_data_stale"):
            lines.append(f"⚠ 全部品种最新日K均已过期（最新仅至 {trade_date}），已暂停生成当日强弱排名。")
        else:
            lines.append("⚠ 当前未能获取到有效内盘日K数据，暂无法生成当日强弱排名，请稍后重试。")
    else:
        oj = ranked.get("overall_judgment") or {}
        if oj.get("headline"):
            lines.append("")
            lines.append("━━ 总体市场强弱判断与主线趋势 ━━")
            lines.append(f"• {oj['headline']}")
            if oj.get("summary"):
                lines.append(f"• 主线结构：{oj['summary']}")
            if oj.get("strategy_focus"):
                lines.append(f"• {oj['strategy_focus']}")

        # --- Section 1: Sector Strength Ranking (Bull & Bear) ---
        sec_bull = ranked.get("sector_bull_ranking") or []
        sec_bear = ranked.get("sector_bear_ranking") or []
        sec_neut = ranked.get("sector_neutral") or []

        lines.append("")
        lines.append("━━ 一、板块强弱排名（多空双方向） ━━")

        lines.append("【板块多头强势榜 ↑】")
        if not sec_bull:
            lines.append("  （今日无综合分 ≥ +5.0 的多头强势板块）")
        for s in sec_bull:
            ldr = (
                f"龙头:{s['leader_bull']['name_zh']}({_fmt_signed_score(s['leader_bull']['strength_score'])})"
                if s.get("leader_bull")
                else "龙头:无"
            )
            cov = f"{s['member_count']}/{s['configured_count']}" if s["member_count"] != s["configured_count"] else f"{s['member_count']}品"
            lines.append(
                f"  {s['direction_rank']}. {s['sector_zh']}({cov}) 综合 {_fmt_signed_score(s['composite_strength'])}｜"
                f"短{_fmt_signed_score(s['short_strength'])} / 中{_fmt_signed_score(s['medium_strength'])} / 长{_fmt_signed_score(s['long_strength'])}"
                f"｜多{s['bull_count']}空{s['bear_count']}(广度{_fmt_signed_score(s['breadth_pct'])}%)｜{ldr}"
            )

        lines.append("【板块空头强势榜 ↓】")
        if not sec_bear:
            lines.append("  （今日无综合分 ≤ -5.0 的空头强势板块）")
        for s in sec_bear:
            ldr = (
                f"领跌:{s['leader_bear']['name_zh']}({_fmt_signed_score(s['leader_bear']['strength_score'])})"
                if s.get("leader_bear")
                else "领跌:无"
            )
            cov = f"{s['member_count']}/{s['configured_count']}" if s["member_count"] != s["configured_count"] else f"{s['member_count']}品"
            lines.append(
                f"  {s['direction_rank']}. {s['sector_zh']}({cov}) 综合 {_fmt_signed_score(s['composite_strength'])}｜"
                f"短{_fmt_signed_score(s['short_strength'])} / 中{_fmt_signed_score(s['medium_strength'])} / 长{_fmt_signed_score(s['long_strength'])}"
                f"｜空{s['bear_count']}多{s['bull_count']}(广度{_fmt_signed_score(s['breadth_pct'])}%)｜{ldr}"
            )

        if sec_neut:
            neut_str = "、".join(f"{s['sector_zh']}({_fmt_signed_score(s['composite_strength'])})" for s in sec_neut)
            lines.append(f"【震荡分化板块 ↔】{neut_str}")

        # --- Section 2: Variety Bull Strength Ranking ---
        v_bull = ranked.get("variety_bull_ranking") or []
        v_bear = ranked.get("variety_bear_ranking") or []

        def _fmt_var_line(v: dict[str, Any]) -> str:
            dec = int(v.get("price_decimals", 0))
            vol_txt = f"量比{v['vol_ratio']:.2f}x" if v.get("vol_ratio") is not None else "量缺"
            oi_txt = f"5日仓{_fmt_signed(v['oi_chg_5d_pct'])}" if v.get("oi_chg_5d_pct") is not None else "仓缺"
            gap_tag = (
                " [20日内疑似换月/跳空]"
                if v.get("roll_gap_dates_20d")
                else (" [60日内疑似换月/跳空]" if v.get("roll_gap_dates_60d") else "")
            )
            return (
                f"  {v['direction_rank']}. {v['name_zh']}({v['symbol']}/{v['sector_zh']}) "
                f"综合 {_fmt_signed_score(v['strength_score'])}｜"
                f"短{_fmt_signed_score(v['short_strength'])} / 中{_fmt_signed_score(v['medium_strength'])} / 长{_fmt_signed_score(v['long_strength'])}"
                f"｜{v['resonance_zh']}｜收{_fmt_price(v['close'], dec)}({_fmt_signed(v['ret_1d_pct'])})"
                f" 偏MA20 {_fmt_signed(v['dist_ma20_pct'])}｜{vol_txt} {oi_txt}{gap_tag}"
            )

        lines.append("")
        lines.append(f"━━ 二、内盘品种多头强势榜（Top {min(top_n_per_direction, len(v_bull))} / 共 {counts.get('bull', 0)} 偏多） ━━")
        if not v_bull:
            lines.append("  （今日无综合分 ≥ +5.0 的多头强势品种）")
        for v in v_bull:
            lines.append(_fmt_var_line(v))

        lines.append("")
        lines.append(f"━━ 三、内盘品种空头强势榜（Top {min(top_n_per_direction, len(v_bear))} / 共 {counts.get('bear', 0)} 偏空） ━━")
        if not v_bear:
            lines.append("  （今日无综合分 ≤ -5.0 的空头强势品种）")
        for v in v_bear:
            lines.append(_fmt_var_line(v))

        # --- Optional Section 4: Core 14 Watchlist Positioning ---
        wl14 = ranked.get("watchlist_14_snapshot") or []
        if include_watchlist_14_highlight and wl14 and total_mon > len(wl14):
            scope_title = "全市场强弱定位" if scope == "all_domestic" else "当前监测池强弱定位"
            lines.append("")
            lines.append(f"━━ 四、重点关注品种{scope_title} ━━")
            for v in wl14:
                if v["strength_direction"] == "bull":
                    rtag = f"多头#{v['direction_rank']}"
                elif v["strength_direction"] == "bear":
                    rtag = f"空头#{v['direction_rank']}"
                else:
                    rtag = "震荡"
                lines.append(
                    f"• {v['name_zh']}({v['symbol']}/{v['sector_zh']}) [{rtag}] 综合{_fmt_signed_score(v['strength_score'])}｜"
                    f"短{_fmt_signed_score(v['short_strength'])} / 中{_fmt_signed_score(v['medium_strength'])} / 长{_fmt_signed_score(v['long_strength'])}｜{v['resonance_zh']}"
                )

    future_bars = ranked.get("future_bars_dropped") or []
    future_syms = ranked.get("future_rejected_symbols") or []
    if future_bars or future_syms:
        lines.append("")
        parts: list[str] = []
        for fb in future_bars[:6]:
            parts.append(f"{fb['name_zh']}({fb['symbol']}:{','.join(fb['dropped_dates'][-2:])})")
        for fs in future_syms[:6]:
            parts.append(f"{fs['name_zh']}({fs['symbol']}:整品剔除/{fs['trade_date']})")
        lines.append(f"⚠ 异常未来K线已剔除：{'、'.join(parts)}")

    if stale_syms:
        lines.append("")
        stale_desc = "、".join(f"{s['name_zh']}({s['symbol']}截至{s['trade_date'][5:]})" for s in stale_syms[:10])
        lines.append(f"⚠ 交易日落后品种（已剔除当日品种与板块排名）：{stale_desc}")

    if fetch_errors:
        lines.append("")
        err_desc = ", ".join(f"{e['symbol']}:{e.get('code') or e.get('error', 'ERROR')}" for e in fetch_errors[:10])
        lines.append(f"⚠ 行情降级提示：{err_desc}")

    lines.append("")
    lines.append("注：全部强弱分基于国内主力连续合约日K确定性计算，经 20 日 ATR 波动率标准化以便跨品种、跨板块可比（主连换月或极端行情可能产生大幅跳空，实盘前请对照主力合约）。本排名仅限授权内部趋势研究参考，不构成自动交易或仓位指令。")
    return "\n".join(lines)


async def generate_cn_futures_strength_ranking_async(
    *,
    scope: Literal["all_domestic", "watchlist_14", "custom"] = "all_domestic",
    symbols: list[str] | None = None,
    top_n_per_direction: int = 10,
    short_weight: float = 0.25,
    medium_weight: float = 0.45,
    long_weight: float = 0.30,
    include_watchlist_14_highlight: bool = True,
    bars_override: dict[str, list[dict[str, Any]]] | None = None,
    as_of_date: date | None = None,
    max_stale_calendar_days: int = 10,
    license_policy: LicensePolicy = CN_FUTURES_MARKET_LICENSE_POLICY,
) -> dict[str, Any]:
    """End-to-end daily multi-horizon (short/medium/long) variety & sector bidirectional strength ranking."""
    if not license_policy.allows("display"):
        raise PermissionError("CN futures strength ranking blocked by license policy")

    if scope == "custom":
        target_syms = validate_and_normalize_symbols(symbols, max_count=len(CN_FUTURES_CATALOG))
    elif scope == "watchlist_14":
        target_syms = list(DEFAULT_14_SYMBOLS)
    else:
        target_syms = list(ALL_DOMESTIC_SYMBOLS)

    if bars_override is not None:
        bars_map, bar_errors = bars_override, []
    else:
        bars_map, bar_errors = await fetch_cn_futures_daily_bars_async(target_syms, defer_future_date_check=True)

    configured_by_sector: dict[str, int] = {}
    for sym in target_syms:
        sec_id = CN_FUTURES_CATALOG[sym].sector
        configured_by_sector[sec_id] = configured_by_sector.get(sec_id, 0) + 1

    err_syms = {e["symbol"] for e in bar_errors}
    # Strict cutoff: never admit next-day / unconfirmed future bars!
    max_dt = as_of_date if as_of_date is not None else datetime.now(_SHANGHAI_TZ).date()
    strength_rows: list[dict[str, Any]] = []
    for sym in target_syms:
        spec = CN_FUTURES_CATALOG[sym]
        row = compute_multi_horizon_strength(
            spec,
            bars_map.get(sym) or [],
            short_weight=short_weight,
            medium_weight=medium_weight,
            long_weight=long_weight,
            max_trade_date=max_dt,
        )
        if row is not None:
            strength_rows.append(row)
        elif sym not in err_syms:
            bar_errors.append({"symbol": sym, "code": "INSUFFICIENT_BARS", "error": "INSUFFICIENT_BARS"})

    ranked = rank_sectors_and_varieties_multi_horizon(
        strength_rows,
        top_n_per_direction=top_n_per_direction,
        as_of_date=as_of_date,
        max_stale_calendar_days=max_stale_calendar_days,
        configured_counts_by_sector=configured_by_sector,
    )
    wechat_text = render_wechat_strength_ranking(
        ranked,
        scope=scope,
        top_n_per_direction=top_n_per_direction,
        weights=(short_weight, medium_weight, long_weight),
        fetch_errors=bar_errors,
        include_watchlist_14_highlight=include_watchlist_14_highlight,
        license_policy=license_policy,
    )
    w_sum = short_weight + medium_weight + long_weight
    return {
        "trade_date": ranked["trade_date"],
        "scope": scope,
        "weights": {
            "short": round(short_weight / w_sum, 3),
            "medium": round(medium_weight / w_sum, 3),
            "long": round(long_weight / w_sum, 3),
        },
        "top_n_per_direction": int(top_n_per_direction),
        "license_scope": license_policy.license_class,
        "allow_public_redistribution": bool(license_policy.allow_export),
        "ranked": ranked,
        "wechat_text": wechat_text,
        "bar_errors": bar_errors,
    }
