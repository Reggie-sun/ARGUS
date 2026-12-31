"""Unit & API tests for Phase 2A China Futures MA20 Trend, Trading Heat & WeChat Daily Briefing Engine."""

from __future__ import annotations

import asyncio
from datetime import date, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

import httpx
import pytest
from fastapi.testclient import TestClient

import argus.mt.market_data as md
from argus.mt.app import create_mt_app
from argus.mt.auth import AurelisHttpSessionVerifier
from argus.mt.market_data import (
    ALL_DOMESTIC_SYMBOLS,
    CN_FUTURES_CATALOG,
    CN_FUTURES_MARKET_LICENSE_POLICY,
    CN_FUTURES_SECTORS,
    DEFAULT_14_SYMBOLS,
    _match_news_to_instruments,
    _sanitize_bars,
    compute_multi_horizon_strength,
    compute_trend_heat_metrics,
    generate_cn_futures_strength_ranking_async,
    generate_cn_futures_wechat_brief_async,
    rank_hot_trend_instruments,
    rank_sectors_and_varieties_multi_horizon,
    render_wechat_daily_brief,
    render_wechat_strength_ranking,
    validate_and_normalize_symbols,
)
from argus.mt.models import LicensePolicy, MAX_CN_FUTURES_RANKING_SYMBOLS
from argus.mt.store import MultiTenantStore


def _make_bars(
    closes: list[float],
    *,
    vol_base: float | None = 100_000.0,
    vol_last: float | None = None,
    oi_start: float | None = 200_000.0,
    oi_step: float = 1_500.0,
    open_gap_idx: int | None = None,
    open_gap_pct: float = 0.0,
    start_day: date | None = None,
    end_day: date | None = None,
) -> list[dict[str, Any]]:
    end_default = end_day or datetime.now(ZoneInfo("Asia/Shanghai")).date()
    base_start = start_day or (end_default - timedelta(days=max(0, len(closes) - 1)))
    bars: list[dict[str, Any]] = []
    for idx, c in enumerate(closes):
        prev_c = closes[idx - 1] if idx > 0 else c
        op = prev_c * (1.0 + open_gap_pct) if open_gap_idx == idx else prev_c
        hi = max(op, c) * 1.002
        lo = min(op, c) * 0.998
        vol = vol_last if (vol_last is not None and idx == len(closes) - 1) else vol_base
        oi = max(1000.0, oi_start + idx * oi_step) if oi_start is not None else None
        bars.append(
            {
                "date": (base_start + timedelta(days=idx)).isoformat(),
                "open": round(op, 4),
                "high": round(hi, 4),
                "low": round(lo, 4),
                "close": round(c, 4),
                "volume": vol,
                "open_interest": oi,
                "settlement": round(c, 4),
            }
        )
    return bars


def _mock_aurelis_transport(token_map: dict[str, dict[str, Any]]) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path != "/api/internal/argus/session":
            return httpx.Response(404, json={"success": False})
        tok = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
        entry = token_map.get(tok)
        if not entry:
            return httpx.Response(401, json={"success": False})
        return httpx.Response(200, json={"success": True, "data": entry})

    return httpx.MockTransport(handler)


def _build_api_client(
    *,
    allowed_tenants: set[str] | None = None,
    dev_local_auth: bool = False,
) -> tuple[TestClient, MultiTenantStore]:
    token_map = {
        "sess-trader": {
            "user_id": 501,
            "tenant_id": "personal:501",
            "username": "cn_futures_team",
            "display_name": "CN Futures Team",
            "role": 1,
            "group": "default",
            "plan_tier": "standard",
            "session_id": "sid-501",
            "credential_kind": "session",
        },
        "sess-other": {
            "user_id": 502,
            "tenant_id": "personal:502",
            "username": "other_tenant",
            "display_name": "Other Tenant",
            "role": 1,
            "group": "default",
            "plan_tier": "standard",
            "session_id": "sid-502",
            "credential_kind": "session",
        },
    }
    store = MultiTenantStore("sqlite:///:memory:")
    verifier = AurelisHttpSessionVerifier(
        internal_base_url="http://127.0.0.1:3000",
        internal_secret="test-internal-tok",
        transport=_mock_aurelis_transport(token_map),
    )
    app = create_mt_app(
        store=store,
        verifier=verifier,
        seed_samples=False,
        dev_local_auth=dev_local_auth,
        allowed_market_brief_tenants=allowed_tenants if allowed_tenants is not None else {"personal:501"},
    )
    return TestClient(app, client=("127.0.0.1", 50000)), store


def test_default_14_symbols_and_strict_validation() -> None:
    expected_14 = {"AU0", "AG0", "LC0", "PS0", "JM0", "P0", "FU0", "IF0", "SA0", "CU0", "NI0", "C0", "LH0", "M0"}
    assert set(DEFAULT_14_SYMBOLS) == expected_14
    assert len(DEFAULT_14_SYMBOLS) == 14
    assert {"IH0", "IC0", "IM0"}.issubset(CN_FUTURES_CATALOG.keys())

    # Deduplication preserves order; None returns default 14
    assert validate_and_normalize_symbols(["p0", "FU0", "P0"]) == ["P0", "FU0"]
    assert validate_and_normalize_symbols(None) == list(DEFAULT_14_SYMBOLS)

    # Explicitly empty, blank, over-limit, or unknown symbols MUST fail
    with pytest.raises(ValueError, match="must not be empty"):
        validate_and_normalize_symbols([])
    with pytest.raises(ValueError, match="Blank symbol"):
        validate_and_normalize_symbols(["   "])
    with pytest.raises(ValueError, match="at most 20"):
        validate_and_normalize_symbols(["P0"] * 21)
    with pytest.raises(ValueError, match="Unknown China futures symbol"):
        validate_and_normalize_symbols(["AU0", "NOT_A_SYMBOL"])


def test_donchian_strict_full_window_and_flat_price_boundaries() -> None:
    # 1. Completely flat market must stay "inside" (never false new_high!)
    flat_bars = _make_bars([4000.0] * 40)
    for b in flat_bars:
        b["open"] = b["high"] = b["low"] = b["close"] = 4000.0
    m_flat = compute_trend_heat_metrics(CN_FUTURES_CATALOG["IF0"], flat_bars, ma_window=20)
    assert m_flat is not None
    assert m_flat["breakout_state"] == "inside"
    assert m_flat["direction"] == "neutral"

    # 2. Prior 20th bar (index -(w+1)) sets high=5100; latest close=5050 > last 19 bars (5000) but < 20th prior bar (5100) -> MUST be "inside"!
    closes = [4900.0 + i * 2.0 for i in range(40)]
    bars = _make_bars(closes)
    # Set high on bar -(20+1) = index 19 to 5100, and latest bar close to 5050
    bars[19]["high"] = 5100.0
    bars[-1]["close"] = 5050.0
    bars[-1]["high"] = 5055.0
    m_blocked = compute_trend_heat_metrics(CN_FUTURES_CATALOG["P0"], bars, ma_window=20)
    assert m_blocked is not None
    assert m_blocked["breakout_state"] == "inside"

    # 3. Latest close strictly equal to prior 20-day high (5100) -> still "inside" (strict `>`)
    bars[-1]["close"] = 5100.0
    bars[-1]["high"] = 5105.0
    m_equal = compute_trend_heat_metrics(CN_FUTURES_CATALOG["P0"], bars, ma_window=20)
    assert m_equal is not None
    assert m_equal["breakout_state"] == "inside"

    # 4. Latest close strictly above 5100 -> "new_high"
    bars[-1]["close"] = 5101.0
    bars[-1]["high"] = 5105.0
    m_break = compute_trend_heat_metrics(CN_FUTURES_CATALOG["P0"], bars, ma_window=20)
    assert m_break is not None
    assert m_break["breakout_state"] == "new_high"


def test_bar_sanitization_nullable_oi_vol_future_and_stale_trade_dates() -> None:
    # Bad date, future date, missing OHLC, inverted OHLC, NaN close, duplicate date, missing volume & OI
    raw = [
        {"date": "bad-date", "open": 100, "high": 105, "low": 95, "close": 100},
        {"date": "2099-01-01", "open": 100, "high": 105, "low": 95, "close": 100},  # future -> dropped
        {"date": "2026-12-01", "open": None, "high": 105, "low": 95, "close": 100},  # missing open -> dropped
        {"date": "2026-12-01", "open": 100, "high": 90, "low": 80, "close": 100},  # inverted OHLC -> dropped
        {"date": "2026-12-02", "open": 100, "high": 105, "low": 95, "close": float("nan")},  # NaN -> dropped
        {"date": "2026-12-03", "open": 100, "high": 105, "low": 95, "close": 101, "v": "", "p": ""},
        {"date": "2026-12-03", "open": 100, "high": 106, "low": 95, "close": 102, "v": None, "p": None},
    ]
    cleaned = _sanitize_bars(raw, max_trade_date=date(2026, 12, 31))
    assert len(cleaned) == 1
    assert cleaned[0]["date"] == "2026-12-03"
    assert cleaned[0]["close"] == 102.0
    assert cleaned[0]["volume"] is None
    assert cleaned[0]["open_interest"] is None

    # Missing volume & OI across bars -> neither fabricated as 0
    bars_no_vol_oi = _make_bars([1000.0 * (1.004**i) for i in range(40)], vol_base=None, oi_start=None)
    m_missing = compute_trend_heat_metrics(CN_FUTURES_CATALOG["P0"], bars_no_vol_oi, ma_window=20)
    assert m_missing is not None
    assert m_missing["vol_latest"] is None
    assert m_missing["vol_ratio"] is None
    assert m_missing["oi_latest"] is None
    assert m_missing["oi_chg_5d_pct"] is None
    assert m_missing["flow_label"] == "量仓缺失(仅看均线)"

    # Short OI sample (30 bars) reports accurate oi_sample_days=30, NOT 60
    bars_30 = _make_bars([1000.0 * (1.004**i) for i in range(30)], oi_start=100_000.0)
    m_30 = compute_trend_heat_metrics(CN_FUTURES_CATALOG["P0"], bars_30, ma_window=20)
    assert m_30 is not None
    assert m_30["oi_sample_days"] == 30

    # Mixed trade dates: lagging FU0 MUST be excluded from today's Top-N ranking and listed in stale_symbols
    bars_fresh = _make_bars([9000.0 * (1.004**i) for i in range(40)], start_day=date(2026, 11, 21))
    bars_stale = _make_bars([3800.0 * (0.996**i) for i in range(40)], start_day=date(2026, 11, 15))
    bars_short = _make_bars([1000.0] * 10)
    res = asyncio.run(
        generate_cn_futures_wechat_brief_async(
            symbols=["P0", "FU0", "AU0"],
            ma_window=20,
            top_n=3,
            include_fundamentals=False,
            bars_override={"P0": bars_fresh, "FU0": bars_stale, "AU0": bars_short},
            as_of_date=date(2026, 12, 30),
        )
    )
    assert any(e["symbol"] == "AU0" and e["code"] == "INSUFFICIENT_BARS" for e in res["bar_errors"])
    assert [x["symbol"] for x in res["ranked"]["top_picks"]] == ["P0"]
    assert [x["symbol"] for x in res["ranked"]["stale_symbols"]] == ["FU0"]
    assert "交易日落后品种（未计入当日排行）" in res["wechat_text"]
    assert "AU0:INSUFFICIENT_BARS" in res["wechat_text"]

    # Whole-pool expired data (>10 calendar days old) -> all_data_stale=True, top_picks=[], zero fake Top-5!
    bars_expired = _make_bars([9000.0 * (1.004**i) for i in range(40)], start_day=date(2026, 10, 1))
    res_exp = asyncio.run(
        generate_cn_futures_wechat_brief_async(
            symbols=["P0"],
            ma_window=20,
            top_n=1,
            include_fundamentals=False,
            bars_override={"P0": bars_expired},
            as_of_date=date(2026, 12, 30),
        )
    )
    assert res_exp["ranked"]["all_data_stale"] is True
    assert res_exp["ranked"]["top_picks"] == []
    assert res_exp["ranked"]["total_monitored"] == 0
    assert "全部品种最新日K均已过期" in res_exp["wechat_text"]


def test_compute_trend_heat_metrics_exact_ma_atr_and_bidirectional_parity() -> None:
    closes_bull = [5000.0 * (1.004**i) for i in range(70)]
    closes_bear = [5000.0 * (0.996**i) for i in range(70)]
    bars_bull = _make_bars(closes_bull, vol_base=100_000.0, vol_last=160_000.0, oi_start=300_000.0, oi_step=3_000.0)
    bars_bear = _make_bars(closes_bear, vol_base=100_000.0, vol_last=160_000.0, oi_start=300_000.0, oi_step=3_000.0)

    mb = compute_trend_heat_metrics(CN_FUTURES_CATALOG["P0"], bars_bull, ma_window=20)
    ms = compute_trend_heat_metrics(CN_FUTURES_CATALOG["FU0"], bars_bear, ma_window=20)
    assert mb is not None and ms is not None
    expected_ma20 = sum(closes_bull[-20:]) / 20.0
    expected_ma60 = sum(closes_bull[-60:]) / 60.0
    assert abs(mb["ma_value"] - round(expected_ma20, 0)) <= 1.0
    assert abs(mb["long_ma_value"] - round(expected_ma60, 0)) <= 1.0
    assert mb["long_ma_window"] == 60
    assert mb["direction"] == "bull" and ms["direction"] == "bear"
    assert mb["breakout_state"] == "new_high" and ms["breakout_state"] == "new_low"
    assert mb["flow_label"] == "顺势增仓放量" and ms["flow_label"] == "顺势增仓放量"
    assert mb["long_ma_aligned"] is True and ms["long_ma_aligned"] is True
    assert mb["atr_method"] == "SMA_TR_20"
    assert mb["dist_ma_in_atr"] > 0 and ms["dist_ma_in_atr"] < 0
    assert abs(mb["base_score"] - ms["base_score"]) <= 1.5

    # Choppy whipsaw has much lower ER and score
    closes_chop = [1000.0 + (22.0 if i % 2 == 0 else -22.0) for i in range(70)]
    m_chop = compute_trend_heat_metrics(CN_FUTURES_CATALOG["SA0"], _make_bars(closes_chop), ma_window=20)
    assert m_chop is not None
    assert m_chop["efficiency_ratio"] < 0.15
    assert mb["base_score"] > m_chop["base_score"] + 40.0


def test_rollover_gap_detection_and_sort_order_tie_breaking() -> None:
    closes = [3000.0 * (0.997**i) for i in range(70)]
    bars = _make_bars(closes, open_gap_idx=62, open_gap_pct=-0.06)
    m = compute_trend_heat_metrics(CN_FUTURES_CATALOG["M0"], bars, ma_window=20)
    assert m is not None
    assert m["roll_gap_dates"] == [bars[62]["date"]]

    # Verify sort rule: composite_score primary, directional tie-breaker when scores equal
    row_high_neutral = {**m, "symbol": "IF0", "direction": "neutral", "base_score": 60.0, "dist_ma_pct": 0.2}
    row_low_trend = {**m, "symbol": "P0", "direction": "bull", "base_score": 55.0, "dist_ma_pct": 3.0}
    row_tie_trend = {**m, "symbol": "FU0", "direction": "bear", "base_score": 60.0, "dist_ma_pct": -3.0}
    ranked = rank_hot_trend_instruments([row_low_trend, row_high_neutral, row_tie_trend], {}, top_n=3)
    assert [x["symbol"] for x in ranked["top_picks"]] == ["FU0", "IF0", "P0"]


def test_news_matching_precision_reverse_repo_gold_futures_and_directive_scrubbing() -> None:
    sample_news = [
        # 1. Corporate equity buyback -> MUST be filtered out from IF0
        {
            "source": "新浪财经7x24",
            "published_at": "12-30 18:00",
            "published_sort_key": "2026-12-30T10:00:00+00:00",
            "title": "【中际旭创：12月30日回购27.21万股A股股份】",
            "text": "中际旭创公告，12月30日回购27.21万股A股股份，涉沪深300成分股。",
            "url": "https://example.com/buyback",
        },
        # 2. Central-bank "逆回购" -> MUST NOT be killed by buyback regex! Should match IF0 as macro!
        {
            "source": "新浪7x24·央行",
            "published_at": "12-30 09:20",
            "published_sort_key": "2026-12-30T01:20:00+00:00",
            "title": "央行今日开展3000亿元7天期逆回购操作，维护月末流动性平稳",
            "text": "央行公开市场今日开展3000亿元7天期逆回购操作。",
            "url": "https://example.com/pboc-rr",
        },
        # 3. "黄金期货" -> MUST NOT be killed by AU0 exclude_keywords!
        {
            "source": "华尔街见闻·商品频道",
            "published_at": "12-30 16:00",
            "published_sort_key": "2026-12-30T08:00:00+00:00",
            "title": "上期所黄金期货仓单库存增加1200千克",
            "text": "上期所黄金期货仓单库存增加1200千克。",
            "url": "https://example.com/au-futures",
        },
        # 4. Pure domestic night-session wrap mentioning 铁矿石 -> MUST be filtered out from P0
        {
            "source": "华尔街见闻·商品频道",
            "published_at": "12-29 23:06",
            "published_sort_key": "2026-12-29T15:06:00+00:00",
            "title": "棕榈油、菜粕、铁矿石夜盘至多收跌0.23%",
            "text": "棕榈油、菜粕、铁矿石夜盘至多收跌0.23%。",
            "url": "https://example.com/night-wrap",
        },
        # 5. External headlines with imperative trade directives (including 平仓/清仓/逢高减仓/whitespace-split 买 入) -> MUST all be dropped!
        {
            "source": "新浪期货·行业/研报",
            "published_at": "12-30",
            "published_sort_key": "2026-12-30T00:00:00+00:00",
            "title": "某机构：建议买入棕榈油、立即做多并满仓持有",
            "text": "某机构：建议买入棕榈油、立即做多并满仓持有。",
            "url": "https://example.com/directive-1",
        },
        {
            "source": "新浪期货·行业/研报",
            "published_at": "12-30",
            "published_sort_key": "2026-12-30T00:00:00+00:00",
            "title": "棕榈油机构策略：建议平仓或立即清仓、逢高减仓",
            "text": "棕榈油机构策略：建议平仓或立即清仓、逢高减仓。",
            "url": "https://example.com/directive-2",
        },
        {
            "source": "新浪期货·行业/研报",
            "published_at": "12-30",
            "published_sort_key": "2026-12-30T00:00:00+00:00",
            "title": "棕榈油早评：可趁回踩 买 入 棕榈油",
            "text": "棕榈油早评：可趁回踩 买 入 棕榈油。",
            "url": "https://example.com/directive-3",
        },
        # 6. LME multi-metal inventory -> exact nickel snippet
        {
            "source": "华尔街见闻·商品频道",
            "published_at": "12-30 17:06",
            "published_sort_key": "2026-12-30T09:06:00+00:00",
            "title": "伦敦金属交易所（LME）：铝库存减少1350吨，铜库存减少225吨，镍库存减少5076吨",
            "text": "伦敦金属交易所（LME）：铝库存减少1350吨，铜库存减少225吨，镍库存减少5076吨。",
            "url": "https://example.com/lme",
        },
    ]

    matched = _match_news_to_instruments(sample_news, ["IF0", "AU0", "P0", "NI0"])
    assert len(matched["IF0"]) == 1
    assert "逆回购" in matched["IF0"][0]["title"]
    assert len(matched["AU0"]) == 1
    assert "黄金期货" in matched["AU0"][0]["title"]
    assert matched["P0"] == []  # both night-wrap AND trade-directive headline dropped!
    assert len(matched["NI0"]) == 1
    assert matched["NI0"][0]["title"] == "LME 镍库存减少5076吨"


def test_fundamentals_status_honesty_and_license_gate() -> None:
    bars = {"P0": _make_bars([9000.0 * (1.003**i) for i in range(40)])}

    # 1. Disabled fundamentals
    res_dis = asyncio.run(
        generate_cn_futures_wechat_brief_async(
            symbols=["P0"], include_fundamentals=False, bars_override=bars
        )
    )
    assert res_dis["fundamentals_status"] == "disabled"
    assert "已关闭公开快讯抓取" in res_dis["wechat_text"]
    assert "近72h公开快讯未见" not in res_dis["wechat_text"]

    # 2. All news sources failed
    res_fail = asyncio.run(
        generate_cn_futures_wechat_brief_async(
            symbols=["P0"],
            include_fundamentals=True,
            bars_override=bars,
            news_override=[],
            news_errors_override=["WSCN:HTTP_503", "SINA_7X24:FETCH_ERROR"],
        )
    )
    assert res_fail["fundamentals_status"] == "fetch_failed"
    assert "公开快讯源暂不可用" in res_fail["wechat_text"]
    assert "近72h公开快讯未见" not in res_fail["wechat_text"]

    # 3. Partial news failure
    res_part = asyncio.run(
        generate_cn_futures_wechat_brief_async(
            symbols=["P0"],
            include_fundamentals=True,
            bars_override=bars,
            news_override=[
                {
                    "source": "新浪财经7x24",
                    "published_at": "12-30 10:00",
                    "published_sort_key": "2026-12-30T02:00:00+00:00",
                    "title": "铜库存小幅变化",
                    "text": "铜库存小幅变化",
                }
            ],
            news_errors_override=["WSCN:HTTP_503"],
        )
    )
    assert res_part["fundamentals_status"] == "partial"
    assert "部分快讯源异常" in res_part["wechat_text"]

    # 4. Revoked license policy fail-closes display
    denied = LicensePolicy(license_class="denied")
    with pytest.raises(PermissionError):
        asyncio.run(
            generate_cn_futures_wechat_brief_async(
                symbols=["P0"], include_fundamentals=False, bars_override=bars, license_policy=denied
            )
        )


def test_market_brief_api_access_gate_unified_budget_and_refund(monkeypatch: pytest.MonkeyPatch) -> None:
    client, store = _build_api_client(allowed_tenants={"personal:501"})

    pub = client.get("/api/intel/public/futures-catalog")
    assert pub.status_code == 200
    assert len(pub.json()["default_symbols"]) == 14
    assert pub.json()["license_scope"] == CN_FUTURES_MARKET_LICENSE_POLICY.license_class
    assert pub.json()["access_policy"] == "allowlisted_internal_team_only"

    fake_bars = {
        "P0": _make_bars([9000.0 * (1.003**i) for i in range(70)], vol_last=170_000.0, oi_step=3500.0),
        "FU0": _make_bars([3800.0 * (0.996**i) for i in range(70)], vol_last=190_000.0, oi_step=4000.0),
    }
    fake_news = [
        {
            "source": "华尔街见闻·商品频道",
            "published_at": "12-30 17:00",
            "published_sort_key": "2026-12-30T09:00:00+00:00",
            "title": "MPOB数据显示马来西亚棕榈油库存环比下滑",
            "text": "MPOB数据显示马来西亚棕榈油库存环比下滑，出口需求强劲。",
            "url": "https://example.com/mpob",
        }
    ]
    outage_mode = {"fail_all": False}

    async def _fake_fetch_bars(symbols, **_kwargs):
        if outage_mode["fail_all"]:
            return {}, [{"symbol": s, "code": "HTTP_503", "error": "HTTP_503"} for s in symbols]
        return {s: fake_bars[s] for s in symbols if s in fake_bars}, []

    async def _fake_fetch_news(**_kwargs):
        return fake_news, [], 5

    monkeypatch.setattr(md, "fetch_cn_futures_daily_bars_async", _fake_fetch_bars)
    monkeypatch.setattr(md, "fetch_cn_commodity_fundamentals_async", _fake_fetch_news)

    h_trader = {"Authorization": "Bearer sess-trader"}
    h_other = {"Authorization": "Bearer sess-other"}

    # Create commodities radar for allowlisted personal:501
    d1 = client.post(
        "/api/intel/radars/draft",
        headers=h_trader,
        json={
            "starter_pack_id": "commodities-fundamentals",
            "selected_facets": {"sectors": ["energy", "precious-metals-macro"]},
            "perspective": "trader",
            "radar_name": "国内大宗20日线团队",
        },
    )
    assert d1.status_code == 200
    radar_id = d1.json()["draft"]["radar_id"]

    # Create non-commodities radar for personal:501 -> must be rejected with 403
    d_ai = client.post(
        "/api/intel/radars/draft",
        headers=h_trader,
        json={"starter_pack_id": "ai-frontiers", "perspective": "engineering", "radar_name": "AI Radar"},
    )
    assert d_ai.status_code == 200
    ai_radar_id = d_ai.json()["draft"]["radar_id"]
    assert client.post(f"/api/intel/radars/{ai_radar_id}/activate", headers=h_trader, json={}).status_code == 200

    # Create active commodities radar for NON-allowlisted personal:502 -> must be rejected with 403!
    d2 = client.post(
        "/api/intel/radars/draft",
        headers=h_other,
        json={"starter_pack_id": "commodities-fundamentals", "selected_facets": {"sectors": ["energy"]}, "perspective": "trader"},
    )
    assert d2.status_code == 200
    other_radar_id = d2.json()["draft"]["radar_id"]
    assert client.post(f"/api/intel/radars/{other_radar_id}/activate", headers=h_other, json={}).status_code == 200

    # 1. Unauth -> 401; cross-tenant -> 404; draft -> 409
    assert client.post(f"/api/intel/radars/{radar_id}/market-brief", json={}).status_code == 401
    assert client.post(f"/api/intel/radars/{radar_id}/market-brief", headers=h_other, json={}).status_code == 404
    assert client.post(f"/api/intel/radars/{radar_id}/market-brief", headers=h_trader, json={}).status_code == 409

    # Activate commodities radar
    assert client.post(f"/api/intel/radars/{radar_id}/activate", headers=h_trader, json={}).status_code == 200

    # 2. Access gate: non-allowlisted tenant -> 403; non-commodities radar -> 403
    assert client.post(f"/api/intel/radars/{other_radar_id}/market-brief", headers=h_other, json={}).status_code == 403
    assert client.post(f"/api/intel/radars/{ai_radar_id}/market-brief", headers=h_trader, json={}).status_code == 403

    # 3. Strict input validation BEFORE quota reservation (zero budget consumed!)
    assert client.post(f"/api/intel/radars/{radar_id}/market-brief", headers=h_trader, json={"symbols": []}).status_code == 422
    assert client.post(f"/api/intel/radars/{radar_id}/market-brief", headers=h_trader, json={"symbols": ["  "]}).status_code == 422
    assert client.post(f"/api/intel/radars/{radar_id}/market-brief", headers=h_trader, json={"ma_window": 60}).status_code == 422
    assert client.post(f"/api/intel/radars/{radar_id}/market-brief", headers=h_trader, json={"unknown_field": 1}).status_code == 422
    assert client.post(f"/api/intel/radars/{radar_id}/market-brief", headers=h_trader, json={"symbols": ["P0", "BAD"]}).status_code == 400
    assert store.get_daily_budget("personal:501")["briefing_count"] == 0

    # 4. Complete upstream outage -> HTTP 503 AND daily briefing budget refunded to 0!
    outage_mode["fail_all"] = True
    outage_resp = client.post(
        f"/api/intel/radars/{radar_id}/market-brief",
        headers=h_trader,
        json={"symbols": ["P0", "FU0"]},
    )
    assert outage_resp.status_code == 503
    assert store.get_daily_budget("personal:501")["briefing_count"] == 0
    outage_mode["fail_all"] = False

    # 5. Valid requests share unified daily briefing budget (standard limit = 6)
    for call_i in range(6):
        ok = client.post(
            f"/api/intel/radars/{radar_id}/market-brief",
            headers=h_trader,
            json={"symbols": ["P0", "FU0"], "ma_window": 20, "top_n": 2, "include_fundamentals": True},
        )
        assert ok.status_code == 200, f"Call {call_i + 1} failed: {ok.text}"
        assert "no-store" in ok.headers.get("cache-control", "")
        body = ok.json()
        assert body["license_scope"] == "internal_research_only"
        assert body["allow_public_redistribution"] is False
        assert body["daily_briefing_budget"]["briefing_count"] == call_i + 1
        assert "MPOB数据显示马来西亚棕榈油库存环比下滑" in body["wechat_text"]

    # 6. 7th valid call hits unified daily briefing limit -> 429
    over = client.post(
        f"/api/intel/radars/{radar_id}/market-brief",
        headers=h_trader,
        json={"symbols": ["P0", "FU0"], "ma_window": 20, "top_n": 2},
    )
    assert over.status_code == 429


def test_dev_local_auth_does_not_bypass_allowlist_for_real_tenants(monkeypatch: pytest.MonkeyPatch) -> None:
    """Even when dev_local_auth=True, real non-allowlisted fallback tenants MUST still get 403!"""
    client, store = _build_api_client(allowed_tenants={"personal:501"}, dev_local_auth=True)
    fake_bars = {"P0": _make_bars([9000.0 * (1.003**i) for i in range(40)])}

    async def _fake_fetch_bars(symbols, **_kwargs):
        return {s: fake_bars[s] for s in symbols if s in fake_bars}, []

    async def _fake_fetch_news(**_kwargs):
        return [], [], 5

    monkeypatch.setattr(md, "fetch_cn_futures_daily_bars_async", _fake_fetch_bars)
    monkeypatch.setattr(md, "fetch_cn_commodity_fundamentals_async", _fake_fetch_news)

    # 1. Real fallback tenant personal:502 (NOT allowlisted) -> MUST still get 403!
    h_other = {"Authorization": "Bearer sess-other"}
    d_other = client.post(
        "/api/intel/radars/draft",
        headers=h_other,
        json={"starter_pack_id": "commodities-fundamentals", "selected_facets": {"sectors": ["energy"]}, "perspective": "trader"},
    )
    r_other = d_other.json()["draft"]["radar_id"]
    assert client.post(f"/api/intel/radars/{r_other}/activate", headers=h_other, json={}).status_code == 200
    assert client.post(f"/api/intel/radars/{r_other}/market-brief", headers=h_other, json={"symbols": ["P0"]}).status_code == 403

    # 2. Session genuinely issued via /api/intel/dev/login -> allowed!
    dev_login = client.post("/api/intel/dev/login", json={"account": "alice"})
    assert dev_login.status_code == 200
    h_dev = {"Authorization": f"Bearer {dev_login.json()['access_token']}"}
    d_dev = client.post(
        "/api/intel/radars/draft",
        headers=h_dev,
        json={"starter_pack_id": "commodities-fundamentals", "selected_facets": {"sectors": ["energy"]}, "perspective": "trader"},
    )
    r_dev = d_dev.json()["draft"]["radar_id"]
    assert client.post(f"/api/intel/radars/{r_dev}/activate", headers=h_dev, json={}).status_code == 200
    ok_dev = client.post(f"/api/intel/radars/{r_dev}/market-brief", headers=h_dev, json={"symbols": ["P0"]})
    assert ok_dev.status_code == 200

    # 3. Task cancellation refunds reserved daily briefing budget via try/finally!
    async def _cancel_bars(_symbols, **_kwargs):
        raise asyncio.CancelledError()

    monkeypatch.setattr(md, "fetch_cn_futures_daily_bars_async", _cancel_bars)
    before_cnt = store.get_daily_budget("personal:101")["briefing_count"]
    with pytest.raises((asyncio.CancelledError, RuntimeError)):
        client.post(f"/api/intel/radars/{r_dev}/market-brief", headers=h_dev, json={"symbols": ["P0"]})
    assert store.get_daily_budget("personal:101")["briefing_count"] == before_cnt


def test_fundamentals_schema_error_marks_fetch_failed(monkeypatch: pytest.MonkeyPatch) -> None:
    """When all news sources return HTTP 200 with malformed schema (ok_sources=0), status MUST be fetch_failed."""
    as_of = date(2026, 12, 30)
    bars = {"P0": _make_bars([9000.0 * (1.003**i) for i in range(40)], end_day=as_of)}

    async def _schema_broken_news(**_kwargs):
        return [], ["WSCN:SCHEMA_ERROR", "SINA_7X24:SCHEMA_ERROR"], 0

    monkeypatch.setattr(md, "fetch_cn_commodity_fundamentals_async", _schema_broken_news)
    res = asyncio.run(
        generate_cn_futures_wechat_brief_async(
            symbols=["P0"],
            include_fundamentals=True,
            bars_override=bars,
            as_of_date=as_of,
        )
    )
    assert res["fundamentals_status"] == "fetch_failed"
    assert "公开快讯源暂不可用" in res["wechat_text"]
    assert "近72h公开快讯未见" not in res["wechat_text"]


def test_all_domestic_catalog_and_10_sectors() -> None:
    assert len(DEFAULT_14_SYMBOLS) == 14
    assert len(ALL_DOMESTIC_SYMBOLS) == MAX_CN_FUTURES_RANKING_SYMBOLS == 63
    assert len(CN_FUTURES_SECTORS) == 10
    assert set(DEFAULT_14_SYMBOLS).issubset(set(ALL_DOMESTIC_SYMBOLS))
    for sym, spec in CN_FUTURES_CATALOG.items():
        assert spec.sector in CN_FUTURES_SECTORS
        assert spec.sector_zh == CN_FUTURES_SECTORS[spec.sector]


def test_unrounded_consistency_future_date_isolation_and_neutral_leaders() -> None:
    as_of = date(2026, 12, 30)
    # 1. Single-member sector with raw score 4.96 (rounds to 5.0!) MUST stay neutral in BOTH variety & sector
    #    and MUST NOT become a bull leader!
    borderline_row = {
        "symbol": "P0",
        "name_zh": "棕榈油",
        "sector": "agri_oil",
        "sector_zh": "油脂油料",
        "trade_date": "2026-12-30",
        "close": 9000,
        "ret_1d_pct": 0.1,
        "dist_ma20_pct": 0.4,
        "short_strength": 5.0,
        "medium_strength": 5.0,
        "long_strength": 4.9,
        "long_horizon_ready": True,
        "strength_score": 5.0,
        "_raw_short": 4.96,
        "_raw_medium": 4.96,
        "_raw_long": 4.96,
        "_raw_strength": 4.96,
        "_raw_dist_ma20": 0.4,
        "strength_direction": "neutral",
        "resonance_state": "mixed",
        "resonance_zh": "多周期分化震荡",
    }
    # 2. Unconfirmed next-day bar (2026-12-31) AND empty trade_date MUST both be rejected!
    future_row = {**borderline_row, "symbol": "SC0", "sector": "energy", "trade_date": "2026-12-31"}
    blank_date_row = {**borderline_row, "symbol": "AU0", "sector": "precious_metals", "trade_date": ""}
    ranked = rank_sectors_and_varieties_multi_horizon([borderline_row, future_row, blank_date_row], as_of_date=as_of)
    assert ranked["trade_date"] == "2026-12-30"
    assert ranked["stale_symbols"] == []
    assert ranked["total_monitored"] == 1
    assert [x["symbol"] for x in ranked["future_rejected_symbols"]] == ["SC0"]
    assert ranked["sector_bull_ranking"] == []
    assert len(ranked["sector_neutral"]) == 1
    assert ranked["sector_neutral"][0]["leader_bull"] is None
    assert ranked["sector_neutral"][0]["leader_bear"] is None
    # Internal _raw_* keys stripped from public output
    assert all(not k.startswith("_raw_") for k in ranked["variety_neutral"][0])
    assert all(not k.startswith("_raw_") for k in ranked["sector_neutral"][0])

    # Also verify empty trade_date is rejected by Phase 2A rank_hot_trend_instruments
    ranked_2a = rank_hot_trend_instruments(
        [{"symbol": "AU0", "trade_date": "", "direction": "bull", "base_score": 80.0, "dist_ma_pct": 3.0}],
        as_of_date=as_of,
    )
    assert ranked_2a["total_monitored"] == 0

    # 3. Direct end-to-end check: next-day bar in raw feed is dropped strictly at as_of_date,
    #    disclosed end-to-end in API + WeChat text, AND custom pool renders "当前监测池强弱定位"
    bars_today = _make_bars([8000.0 * (1.003**i) for i in range(80)], end_day=as_of)
    bars_plus1 = _make_bars([600.0 * (0.996**i) for i in range(80)], end_day=as_of + timedelta(days=1))
    res = asyncio.run(
        generate_cn_futures_strength_ranking_async(
            scope="custom",
            symbols=["P0", "SC0"],
            bars_override={"P0": bars_today, "SC0": bars_plus1},
            as_of_date=as_of,
        )
    )
    assert res["trade_date"] == "2026-12-30"
    assert res["ranked"]["stale_symbols"] == []
    assert res["ranked"]["total_monitored"] == 2
    assert len(res["ranked"]["future_bars_dropped"]) == 1
    assert res["ranked"]["future_bars_dropped"][0]["symbol"] == "SC0"
    assert res["ranked"]["future_bars_dropped"][0]["dropped_dates"] == ["2026-12-31"]
    assert "异常未来K线已剔除" in res["wechat_text"]
    assert "重点关注品种当前监测池强弱定位" in res["wechat_text"]
    assert "全市场强弱定位" not in res["wechat_text"]


def test_multi_horizon_strength_mirror_symmetry_vol_invariance_and_short_history() -> None:
    # 1. Exact linear mirror symmetry: uptrend vs downtrend must produce exact opposite scores
    closes_up = [5000.0 + i * 15.0 for i in range(85)]
    closes_dn = [5000.0 - i * 15.0 for i in range(85)]
    bars_up = _make_bars(closes_up)
    bars_dn = _make_bars(closes_dn)
    # Force exact symmetric high/low envelopes around close so ATR20 matches identically
    for b_u, b_d in zip(bars_up, bars_dn):
        b_u["open"] = b_u["close"] - 10.0
        b_u["high"] = b_u["close"] + 8.0
        b_u["low"] = b_u["open"] - 8.0
        b_d["open"] = b_d["close"] + 10.0
        b_d["high"] = b_d["open"] + 8.0
        b_d["low"] = b_d["close"] - 8.0

    su = compute_multi_horizon_strength(CN_FUTURES_CATALOG["P0"], bars_up)
    sd = compute_multi_horizon_strength(CN_FUTURES_CATALOG["FU0"], bars_dn)
    assert su is not None and sd is not None
    assert su["long_horizon_ready"] is True and sd["long_horizon_ready"] is True
    assert su["strength_direction"] == "bull" and sd["strength_direction"] == "bear"
    assert su["resonance_state"] == "bull_all_aligned"
    assert sd["resonance_state"] == "bear_all_aligned"
    assert abs(su["short_strength"] + sd["short_strength"]) <= 0.2
    assert abs(su["medium_strength"] + sd["medium_strength"]) <= 0.2
    assert abs(su["long_strength"] + sd["long_strength"]) <= 0.2
    assert abs(su["strength_score"] + sd["strength_score"]) <= 0.2

    # 2. Volatility / price-scale invariance: scaling all OHLC by 10x gives identical strength scores
    bars_10x = [
        {**b, "open": b["open"] * 10.0, "high": b["high"] * 10.0, "low": b["low"] * 10.0, "close": b["close"] * 10.0}
        for b in bars_up
    ]
    s10 = compute_multi_horizon_strength(CN_FUTURES_CATALOG["CU0"], bars_10x)
    assert s10 is not None
    assert s10["short_strength"] == pytest.approx(su["short_strength"], abs=0.1)
    assert s10["medium_strength"] == pytest.approx(su["medium_strength"], abs=0.1)
    assert s10["long_strength"] == pytest.approx(su["long_strength"], abs=0.1)
    assert s10["strength_score"] == pytest.approx(su["strength_score"], abs=0.1)

    # 3. Completely flat bars (ATR == 0) stay neutral 0.0 without division errors
    flat_bars = _make_bars([3000.0] * 80)
    for b in flat_bars:
        b["open"] = b["high"] = b["low"] = b["close"] = 3000.0
    sf = compute_multi_horizon_strength(CN_FUTURES_CATALOG["C0"], flat_bars)
    assert sf is not None
    assert sf["short_strength"] == 0.0
    assert sf["medium_strength"] == 0.0
    assert sf["long_strength"] == 0.0
    assert sf["strength_score"] == 0.0
    assert sf["strength_direction"] == "neutral"

    # 4. Short history (40 bars < 70) cleanly disables long horizon and renormalizes weights
    s_short = compute_multi_horizon_strength(CN_FUTURES_CATALOG["PS0"], bars_up[-40:])
    assert s_short is not None
    assert s_short["long_horizon_ready"] is False
    assert s_short["long_strength"] is None
    assert s_short["weights_applied"]["long"] == 0.0
    assert pytest.approx(s_short["weights_applied"]["short"] + s_short["weights_applied"]["medium"], abs=0.01) == 1.0


def test_multi_horizon_resonance_pullback_and_bounce() -> None:
    # Strong 75-day uptrend followed by 5-day mild pullback -> 中长偏多·短线回踩
    closes_pb = [4000.0 + i * 25.0 for i in range(75)]
    for k in range(5):
        closes_pb.append(closes_pb[-1] - 35.0)
    m_pb = compute_multi_horizon_strength(CN_FUTURES_CATALOG["P0"], _make_bars(closes_pb))
    assert m_pb is not None
    assert m_pb["medium_strength"] >= 15.0
    assert m_pb["long_strength"] is not None and m_pb["long_strength"] >= 15.0
    assert m_pb["short_strength"] < 0.0
    assert m_pb["resonance_state"] == "bull_pullback"

    # Strong 75-day downtrend followed by 5-day bounce -> 中长偏空·短线反抽
    closes_bn = [8000.0 - i * 25.0 for i in range(75)]
    for k in range(5):
        closes_bn.append(closes_bn[-1] + 35.0)
    m_bn = compute_multi_horizon_strength(CN_FUTURES_CATALOG["FU0"], _make_bars(closes_bn))
    assert m_bn is not None
    assert m_bn["medium_strength"] <= -15.0
    assert m_bn["long_strength"] is not None and m_bn["long_strength"] <= -15.0
    assert m_bn["short_strength"] > 0.0
    assert m_bn["resonance_state"] == "bear_bounce"


def test_sector_and_variety_bidirectional_ranking_excludes_stale_symbols() -> None:
    as_of = date(2026, 12, 30)
    bars_map = {
        # Bull sector: agri_oil (2 fresh bullish varieties)
        "P0": _make_bars([8000.0 * (1.004**i) for i in range(80)], end_day=as_of),
        "Y0": _make_bars([7500.0 * (1.0025**i) for i in range(80)], end_day=as_of),
        # Bear sector: energy (SC0 fresh bearish, FU0 lagging stale by 6 days -> MUST be excluded!)
        "SC0": _make_bars([600.0 * (0.995**i) for i in range(80)], end_day=as_of),
        "FU0": _make_bars([3800.0 * (0.992**i) for i in range(80)], end_day=as_of - timedelta(days=6)),
        # Split neutral sector: base_metals (CU0 mild up, NI0 mild down)
        "CU0": _make_bars([90000.0 + i * 200.0 for i in range(80)], end_day=as_of),
        "NI0": _make_bars([120000.0 - i * 260.0 for i in range(80)], end_day=as_of),
    }
    res = asyncio.run(
        generate_cn_futures_strength_ranking_async(
            scope="custom",
            symbols=["P0", "Y0", "SC0", "FU0", "CU0", "NI0"],
            top_n_per_direction=5,
            bars_override=bars_map,
            as_of_date=as_of,
        )
    )
    ranked = res["ranked"]
    assert ranked["all_data_stale"] is False
    # Stale FU0 excluded from both variety and sector rankings
    assert [s["symbol"] for s in ranked["stale_symbols"]] == ["FU0"]
    assert "FU0" not in [v["symbol"] for v in ranked["variety_bear_all"]]
    assert [s["sector"] for s in ranked["sector_bull_ranking"]] == ["agri_oil"]
    assert [s["sector"] for s in ranked["sector_bear_ranking"]] == ["energy"]
    energy_sec = ranked["sector_bear_ranking"][0]
    assert energy_sec["configured_count"] == 2 and energy_sec["member_count"] == 1
    assert energy_sec["breadth_pct"] == -100.0
    assert ranked["sector_bull_ranking"][0]["breadth_pct"] == 100.0

    # WeChat output formatting & zero trade directives
    txt = res["wechat_text"]
    assert "内盘期货短中长周期强弱与板块排名" in txt
    assert "板块多头强势榜" in txt
    assert "板块空头强势榜" in txt
    assert "内盘品种多头强势榜" in txt
    assert "内盘品种空头强势榜" in txt
    assert "交易日落后品种（已剔除当日品种与板块排名）" in txt
    for forbidden in ("建议买入", "立即做多", "建议做空", "建议平仓", "止损位"):
        assert forbidden not in txt

    # Whole-pool expired -> empty rankings and clear warning
    expired_bars = {"P0": _make_bars([8000.0 * (1.003**i) for i in range(80)], start_day=date(2026, 8, 1))}
    res_exp = asyncio.run(
        generate_cn_futures_strength_ranking_async(
            scope="custom", symbols=["P0"], bars_override=expired_bars, as_of_date=as_of
        )
    )
    assert res_exp["ranked"]["all_data_stale"] is True
    assert res_exp["ranked"]["total_monitored"] == 0
    assert res_exp["ranked"]["sector_all_ranking"] == []
    assert "全部品种最新日K均已过期" in res_exp["wechat_text"]


def test_strength_ranking_api_validation_auth_budget_and_cancel_refund(monkeypatch: pytest.MonkeyPatch) -> None:
    client, store = _build_api_client(allowed_tenants={"personal:501"})

    # Public catalog now exposes 10 sectors and 63 domestic symbols
    pub = client.get("/api/intel/public/futures-catalog")
    assert pub.status_code == 200
    assert len(pub.json()["sectors"]) == 10
    assert len(pub.json()["all_domestic_symbols"]) == 63

    fake_bars = {
        "P0": _make_bars([8000.0 * (1.004**i) for i in range(80)]),
        "Y0": _make_bars([7500.0 * (1.002**i) for i in range(80)]),
        "SC0": _make_bars([600.0 * (0.995**i) for i in range(80)]),
        "FU0": _make_bars([3800.0 * (0.994**i) for i in range(80)]),
    }
    mode = {"state": "ok"}

    async def _fake_fetch_bars(symbols, **_kwargs):
        if mode["state"] == "cancel":
            raise asyncio.CancelledError()
        if mode["state"] == "outage":
            return {}, [{"symbol": s, "code": "HTTP_503", "error": "HTTP_503"} for s in symbols]
        return {s: fake_bars[s] for s in symbols if s in fake_bars}, []

    monkeypatch.setattr(md, "fetch_cn_futures_daily_bars_async", _fake_fetch_bars)

    h_trader = {"Authorization": "Bearer sess-trader"}
    h_other = {"Authorization": "Bearer sess-other"}
    d1 = client.post(
        "/api/intel/radars/draft",
        headers=h_trader,
        json={"starter_pack_id": "commodities-fundamentals", "selected_facets": {"sectors": ["energy"]}, "perspective": "trader"},
    )
    radar_id = d1.json()["draft"]["radar_id"]

    # Auth / isolation / draft checks
    assert client.post(f"/api/intel/radars/{radar_id}/strength-ranking", json={}).status_code == 401
    assert client.post(f"/api/intel/radars/{radar_id}/strength-ranking", headers=h_other, json={}).status_code == 404
    assert client.post(f"/api/intel/radars/{radar_id}/strength-ranking", headers=h_trader, json={}).status_code == 409
    assert client.post(f"/api/intel/radars/{radar_id}/activate", headers=h_trader, json={}).status_code == 200

    # Strict validation before budget reservation (zero budget consumed):
    # scope/symbols mismatch, extra fields, boolean weight, out-of-range top_n, unknown symbol
    assert client.post(f"/api/intel/radars/{radar_id}/strength-ranking", headers=h_trader, json={"scope": "custom"}).status_code == 422
    assert client.post(f"/api/intel/radars/{radar_id}/strength-ranking", headers=h_trader, json={"scope": "all_domestic", "symbols": ["P0"]}).status_code == 422
    assert client.post(f"/api/intel/radars/{radar_id}/strength-ranking", headers=h_trader, json={"extra_key": 1}).status_code == 422
    assert client.post(f"/api/intel/radars/{radar_id}/strength-ranking", headers=h_trader, json={"short_weight": True}).status_code == 422
    assert client.post(f"/api/intel/radars/{radar_id}/strength-ranking", headers=h_trader, json={"top_n_per_direction": 64}).status_code == 422
    assert client.post(f"/api/intel/radars/{radar_id}/strength-ranking", headers=h_trader, json={"scope": "custom", "symbols": ["P0", "NOPE"]}).status_code == 400
    assert store.get_daily_budget("personal:501")["briefing_count"] == 0

    # Valid call returns bidirectional variety + sector rankings & consumes 1 unified daily budget unit
    ok = client.post(
        f"/api/intel/radars/{radar_id}/strength-ranking",
        headers=h_trader,
        json={"scope": "custom", "symbols": ["P0", "Y0", "SC0", "FU0"], "top_n_per_direction": 5},
    )
    assert ok.status_code == 200
    assert "no-store" in ok.headers.get("cache-control", "")
    body = ok.json()
    assert body["daily_briefing_budget"]["briefing_count"] == 1
    assert len(body["ranked"]["sector_bull_ranking"]) == 1
    assert len(body["ranked"]["sector_bear_ranking"]) == 1
    assert body["ranked"]["variety_bull_ranking"][0]["symbol"] == "P0"
    assert body["ranked"]["variety_bear_ranking"][0]["symbol"] == "FU0"

    # Outage -> 503 + budget refunded (count remains 1)
    mode["state"] = "outage"
    assert client.post(
        f"/api/intel/radars/{radar_id}/strength-ranking",
        headers=h_trader,
        json={"scope": "custom", "symbols": ["P0"]},
    ).status_code == 503
    assert store.get_daily_budget("personal:501")["briefing_count"] == 1

    # Cancellation -> budget refunded via try/finally (count remains 1)
    mode["state"] = "cancel"
    with pytest.raises((asyncio.CancelledError, RuntimeError)):
        client.post(
            f"/api/intel/radars/{radar_id}/strength-ranking",
            headers=h_trader,
            json={"scope": "custom", "symbols": ["P0"]},
        )
    assert store.get_daily_budget("personal:501")["briefing_count"] == 1

    # Failure during final budget-snapshot lookup BEFORE commit -> budget refunded (count remains 1)
    mode["state"] = "ok"
    real_get_budget = store.get_daily_budget

    def _boom_budget(*_a, **_kw):
        raise RuntimeError("transient db read error")

    monkeypatch.setattr(store, "get_daily_budget", _boom_budget)
    with pytest.raises(RuntimeError, match="transient db read error"):
        client.post(
            f"/api/intel/radars/{radar_id}/strength-ranking",
            headers=h_trader,
            json={"scope": "custom", "symbols": ["P0"]},
        )
    monkeypatch.setattr(store, "get_daily_budget", real_get_budget)
    assert store.get_daily_budget("personal:501")["briefing_count"] == 1
