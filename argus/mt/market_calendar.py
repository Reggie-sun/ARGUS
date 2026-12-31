"""Phase 2C-1 China Futures Trading Calendar, Extended Commercial LicensePolicy,
Four-Layer Freshness Validator & Pluggable MarketDataProvider Abstraction.

Design invariants (from Codex-audited Phase 2C plan):
1. CommercialLicensePolicy extends LicensePolicy with explicit commercial distribution
   dimensions (`audience_scope`, `allow_snapshot_storage`, `allow_derived_distribution`,
   `allowed_channels`, `allow_cross_tenant_cache`, `retention_days`, `valid_from/until`,
   `license_version`). Default-deny fail-closed on expiry or missing scope.
2. ChinaFuturesTradingCalendar is strictly fail-closed: if the target year is missing
   from the loaded official calendar table, trading-day resolution pauses instead of
   falling back to naive Mon–Fri weekday assumptions.
3. Four-layer freshness validator checks global (>=85%), sector-level, user-watchlist,
   and exact per-symbol `trade_date == expected_trade_date` + `is_final=True`.
4. Pluggable MarketDataProvider separates internal-research adapters (`allow_export=False`)
   from commercial-licensed adapters (`allow_export=True`) with zero engine rewrite.
"""

from __future__ import annotations

import json
import logging
import math
import os
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta, timezone
from pathlib import Path
from typing import Any, Literal, Protocol
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

import httpx
from pydantic import Field, model_validator

from ..security import create_safe_async_client, redact_secrets, safe_async_request
from .market_data import (
    ALL_DOMESTIC_SYMBOLS,
    CN_FUTURES_CATALOG,
    CN_FUTURES_SECTORS,
    fetch_cn_futures_daily_bars_async,
)
from .models import LicensePolicy

logger = logging.getLogger(__name__)

_SHANGHAI_TZ = ZoneInfo("Asia/Shanghai")

AudienceScopeKind = Literal["internal_only", "allowlisted", "public"]
DeliveryChannelKind = Literal["h5", "email", "wxpusher", "feishu", "wechat_oa"]

# Post-close capture & backfill schedule in Asia/Shanghai (HH, MM)
POST_CLOSE_PRECAPTURE_SLOT = (15, 20)
POST_CLOSE_PRIMARY_SLOT = (15, 30)
POST_CLOSE_BACKFILL_SLOTS: tuple[tuple[int, int], ...] = ((15, 40), (15, 55), (16, 15))
POST_CLOSE_CUTOFF_SLOT = (16, 20)


# ---------------------------------------------------------------------------
# 1. Extended Commercial License Policy (Fail-Closed)
# ---------------------------------------------------------------------------

class CommercialLicensePolicy(LicensePolicy):
    """Commercial-grade extension of LicensePolicy covering audience, snapshot cache,
    derived distribution, channel allowlists, retention, and validity dates.
    """

    audience_scope: AudienceScopeKind = "internal_only"
    allow_snapshot_storage: bool = False
    allow_derived_distribution: bool = False
    allowed_channels: tuple[DeliveryChannelKind, ...] = ("h5",)
    allow_cross_tenant_cache: bool = False
    retention_days: int = Field(default=30, ge=0, le=3650)
    valid_from: str = Field(default="", max_length=40)
    valid_until: str = Field(default="", max_length=40)
    license_version: int = Field(default=1, ge=1)

    @model_validator(mode="after")
    def _enforce_commercial_dependencies(self) -> "CommercialLicensePolicy":
        if not self.allow_ingest:
            if any((self.allow_snapshot_storage, self.allow_derived_distribution, self.allow_cross_tenant_cache)):
                raise ValueError("allow_ingest must be True before commercial storage/distribution flags are enabled")
        if self.allow_cross_tenant_cache and not self.allow_snapshot_storage:
            raise ValueError("allow_cross_tenant_cache requires allow_snapshot_storage=True")
        if self.allow_derived_distribution and not self.allow_display_in_app:
            raise ValueError("allow_derived_distribution requires allow_display_in_app=True")
        return self

    def is_active_at(self, now_utc: datetime | None = None) -> bool:
        ref = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        if self.valid_from:
            try:
                vf = datetime.fromisoformat(self.valid_from.replace("Z", "+00:00"))
                if vf.tzinfo is None:
                    vf = vf.replace(tzinfo=timezone.utc)
                if ref < vf.astimezone(timezone.utc):
                    return False
            except ValueError:
                return False
        if self.valid_until:
            try:
                vu = datetime.fromisoformat(self.valid_until.replace("Z", "+00:00"))
                if vu.tzinfo is None:
                    vu = vu.replace(tzinfo=timezone.utc)
                if ref > vu.astimezone(timezone.utc):
                    return False
            except ValueError:
                return False
        return True

    def allows_audience(self, caller_audience: AudienceScopeKind) -> bool:
        rank = {"internal_only": 0, "allowlisted": 1, "public": 2}
        return rank[self.audience_scope] >= rank[caller_audience]

    def allows_commercial_action(
        self,
        action: Literal[
            "ingest",
            "snapshot_store",
            "cross_tenant_cache",
            "display_h5",
            "copy_export",
            "deliver_external",
            "llm_process",
        ],
        *,
        channel: DeliveryChannelKind = "h5",
        audience: AudienceScopeKind = "public",
        now_utc: datetime | None = None,
    ) -> bool:
        if not self.is_active_at(now_utc):
            return False
        if not self.allow_ingest:
            return False
        if action == "ingest":
            return True
        if action == "snapshot_store":
            return bool(self.allow_snapshot_storage)
        if action == "cross_tenant_cache":
            return bool(self.allow_snapshot_storage and self.allow_cross_tenant_cache)
        if not self.allows_audience(audience):
            return False
        if action == "display_h5":
            return bool(self.allow_display_in_app and "h5" in self.allowed_channels)
        if action == "copy_export":
            return bool(self.allow_display_in_app and self.allow_export and self.allow_derived_distribution)
        if action == "deliver_external":
            return bool(
                self.allow_display_in_app
                and self.allow_export
                and self.allow_derived_distribution
                and channel in self.allowed_channels
            )
        if action == "llm_process":
            return bool(self.allow_llm_process)
        return False


# Internal preview adapter policy: strictly blocked from public audience, cross-tenant cache, copy, and external push!
INTERNAL_CN_FUTURES_COMMERCIAL_POLICY = CommercialLicensePolicy(
    license_class="internal_research_only",
    audience_scope="allowlisted",
    allow_ingest=True,
    allow_store_full_text=False,
    allow_llm_process=False,
    allow_display_in_app=True,
    allow_export=False,
    allow_snapshot_storage=False,
    allow_derived_distribution=False,
    allowed_channels=("h5",),
    allow_cross_tenant_cache=False,
    retention_days=7,
    license_version=1,
    reviewed_at="2026-12-30",
    terms_url="internal://argus/cn-futures-internal-research-only",
)


def make_licensed_commercial_policy(
    *,
    license_class: str = "commercial_licensed",
    audience_scope: AudienceScopeKind = "public",
    allowed_channels: tuple[DeliveryChannelKind, ...] = ("h5", "email", "wxpusher", "feishu"),
    retention_days: int = 90,
    valid_from: str = "2026-01-01T00:00:00+00:00",
    valid_until: str = "2028-12-31T23:59:59+00:00",
    license_version: int = 1,
    allow_llm_process: bool = False,
    terms_url: str = "",
) -> CommercialLicensePolicy:
    return CommercialLicensePolicy(
        license_class=license_class,
        audience_scope=audience_scope,
        allow_ingest=True,
        allow_store_full_text=False,
        allow_llm_process=allow_llm_process,
        allow_display_in_app=True,
        allow_export=True,
        allow_snapshot_storage=True,
        allow_derived_distribution=True,
        allowed_channels=allowed_channels,
        allow_cross_tenant_cache=True,
        retention_days=retention_days,
        valid_from=valid_from,
        valid_until=valid_until,
        license_version=license_version,
        reviewed_at="2026-12-30",
        terms_url=terms_url,
    )


# ---------------------------------------------------------------------------
# 2. Official China Futures Annual Trading Calendar (Fail-Closed)
# ---------------------------------------------------------------------------

# Official mainland China exchange closed weekday holidays (Sat/Sun closed automatically;
# China futures exchanges do NOT open on compensatory weekend workdays).
_BUILTIN_CN_FUTURES_HOLIDAYS: dict[int, set[str]] = {
    2025: {
        "2025-01-01",
        "2025-01-28", "2025-01-29", "2025-01-30", "2025-01-31", "2025-02-03", "2025-02-04",
        "2025-04-04",
        "2025-05-01", "2025-05-02", "2025-05-05",
        "2025-06-02",
        "2025-10-01", "2025-10-02", "2025-10-03", "2025-10-06", "2025-10-07", "2025-10-08",
    },
    2026: {
        "2026-01-01", "2026-01-02",
        "2026-02-16", "2026-02-17", "2026-02-18", "2026-02-19", "2026-02-20", "2026-02-23",
        "2026-04-06",
        "2026-05-01", "2026-05-04", "2026-05-05",
        "2026-06-19",
        "2026-09-25",
        "2026-10-01", "2026-10-02", "2026-10-05", "2026-10-06", "2026-10-07",
    },
    2027: {
        "2027-01-01",
        "2027-02-05", "2027-02-08", "2027-02-09", "2027-02-10", "2027-02-11", "2027-02-12",
        "2027-04-05",
        "2027-05-03", "2027-05-04", "2027-05-05",
        "2027-06-09",
        "2027-09-15",
        "2027-10-01", "2027-10-04", "2027-10-05", "2027-10-06", "2027-10-07",
    },
}


@dataclass(frozen=True, slots=True)
class TradingDayDecision:
    target_date: date
    is_trading_day: bool
    reason: str
    calendar_valid: bool


class ChinaFuturesTradingCalendar:
    """Fail-closed annual trading calendar for domestic China futures exchanges.

    If a year is not covered by the loaded calendar, `check_trading_day` returns
    `calendar_valid=False, is_trading_day=False` rather than falling back to naive Mon–Fri.
    """

    def __init__(self, holidays_by_year: dict[int, set[str]] | None = None) -> None:
        base = {yr: set(days) for yr, days in _BUILTIN_CN_FUTURES_HOLIDAYS.items()}
        if holidays_by_year is not None:
            base = {int(yr): {str(d)[:10] for d in days} for yr, days in holidays_by_year.items()}
        self._holidays_by_year = base

    @classmethod
    def from_env_or_builtin(cls) -> "ChinaFuturesTradingCalendar":
        path_str = os.getenv("ARGUS_CN_FUTURES_CALENDAR_FILE", "").strip()
        if not path_str:
            return cls()
        p = Path(path_str)
        if not p.is_file():
            return cls(holidays_by_year={})  # fail-closed if operator pointed to a missing override file!
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
            parsed = {int(yr): {str(d)[:10] for d in days} for yr, days in raw.items()}
            return cls(holidays_by_year=parsed)
        except Exception:
            return cls(holidays_by_year={})  # fail-closed on malformed calendar file!

    @property
    def covered_years(self) -> tuple[int, ...]:
        return tuple(sorted(self._holidays_by_year.keys()))

    def check_trading_day(self, d: date) -> TradingDayDecision:
        if d.year not in self._holidays_by_year:
            return TradingDayDecision(
                target_date=d,
                is_trading_day=False,
                reason="calendar_missing_fail_closed",
                calendar_valid=False,
            )
        if d.weekday() >= 5:
            return TradingDayDecision(target_date=d, is_trading_day=False, reason="weekend", calendar_valid=True)
        if d.isoformat() in self._holidays_by_year[d.year]:
            return TradingDayDecision(target_date=d, is_trading_day=False, reason="exchange_holiday", calendar_valid=True)
        return TradingDayDecision(target_date=d, is_trading_day=True, reason="trading_day", calendar_valid=True)

    def next_trading_day(self, after_or_on: date, *, include_self: bool = True) -> date | None:
        cur = after_or_on if include_self else (after_or_on + timedelta(days=1))
        for _ in range(30):
            dec = self.check_trading_day(cur)
            if not dec.calendar_valid:
                return None
            if dec.is_trading_day:
                return cur
            cur += timedelta(days=1)
        return None

    def compute_next_post_close_run_utc(
        self,
        from_utc: datetime,
        *,
        schedule_hour: int = 15,
        schedule_minute: int = 30,
        tz_name: str = "Asia/Shanghai",
    ) -> str | None:
        """Compute next valid trading-day run timestamp in ISO UTC (returns None if calendar uncovered)."""
        tz = ZoneInfo(tz_name or "Asia/Shanghai")
        local_now = from_utc.astimezone(tz)
        candidate_date = local_now.date()
        today_dec = self.check_trading_day(candidate_date)
        if not today_dec.calendar_valid:
            return None
        if today_dec.is_trading_day:
            target_local = datetime.combine(candidate_date, time(schedule_hour, schedule_minute), tzinfo=tz)
            if target_local > local_now:
                return target_local.astimezone(timezone.utc).replace(microsecond=0).isoformat()
        nxt = self.next_trading_day(candidate_date, include_self=False)
        if nxt is None:
            return None
        target_local = datetime.combine(nxt, time(schedule_hour, schedule_minute), tzinfo=tz)
        return target_local.astimezone(timezone.utc).replace(microsecond=0).isoformat()

    def next_backfill_retry_utc(
        self,
        now_utc: datetime,
        trade_date: date,
        *,
        tz_name: str = "Asia/Shanghai",
    ) -> str | None:
        """Return the next post-close backfill retry slot (15:40 / 15:55 / 16:15) or None past cutoff."""
        tz = ZoneInfo(tz_name or "Asia/Shanghai")
        local_now = now_utc.astimezone(tz)
        cutoff = datetime.combine(trade_date, time(*POST_CLOSE_CUTOFF_SLOT), tzinfo=tz)
        if local_now >= cutoff:
            return None
        for hh, mm in POST_CLOSE_BACKFILL_SLOTS:
            slot = datetime.combine(trade_date, time(hh, mm), tzinfo=tz)
            if slot > local_now:
                return slot.astimezone(timezone.utc).replace(microsecond=0).isoformat()
        return None


# ---------------------------------------------------------------------------
# 3. Four-Layer Snapshot Freshness & Coverage Validator
# ---------------------------------------------------------------------------

def evaluate_snapshot_freshness(
    *,
    expected_trade_date: date,
    configured_symbols: list[str],
    bars_by_symbol: dict[str, list[dict[str, Any]]],
    required_watchlist_symbols: list[str] | None = None,
    min_global_coverage_pct: float = 85.0,
    min_sector_coverage_pct: float = 50.0,
    min_bars_for_calc: int = 26,
) -> dict[str, Any]:
    """Four-layer automated daily report freshness & quality gate (zero previous-day substitution!).

    Layer 1: Global coverage >= min_global_coverage_pct (default 85%).
    Layer 2: Per-sector coverage & min valid member count.
    Layer 3: User's required watchlist symbols must ALL be present, strictly `is_final is True`, and dated today.
    Layer 4: Per-symbol exact `trade_date == expected_trade_date`, explicit `is_final is True` (fail-closed when omitted!),
             and valid bar history >= min_bars_for_calc.
    """
    exp_iso = expected_trade_date.isoformat()
    valid_symbols: list[str] = []
    missing_or_stale: list[dict[str, str]] = []
    by_sector_cfg: dict[str, list[str]] = {}
    by_sector_ok: dict[str, list[str]] = {}

    def _check_symbol_bars(sym: str) -> tuple[bool, str]:
        bars = bars_by_symbol.get(sym) or []
        if len(bars) < min_bars_for_calc:
            return False, "insufficient_bars"
        last = bars[-1]
        last_date = str(last.get("date") or "").strip()[:10]
        if last_date != exp_iso:
            return False, f"stale_date:{last_date or 'missing'}"
        if last.get("is_final") is not True:
            return False, "not_final"
        return True, "ok"

    for sym in configured_symbols:
        spec = CN_FUTURES_CATALOG.get(sym)
        sec = spec.sector if spec else "unknown"
        by_sector_cfg.setdefault(sec, []).append(sym)
        ok_sym, reason = _check_symbol_bars(sym)
        if not ok_sym:
            missing_or_stale.append({"symbol": sym, "reason": reason})
            continue
        valid_symbols.append(sym)
        by_sector_ok.setdefault(sec, []).append(sym)

    total_cfg = len(configured_symbols)
    global_cov_pct = round((len(valid_symbols) / total_cfg * 100.0), 1) if total_cfg > 0 else 0.0
    global_ok = total_cfg > 0 and global_cov_pct >= float(min_global_coverage_pct)

    sector_report: dict[str, dict[str, Any]] = {}
    weak_sectors: list[str] = []
    for sec, cfg_list in by_sector_cfg.items():
        ok_list = by_sector_ok.get(sec, [])
        sec_cov = round((len(ok_list) / len(cfg_list) * 100.0), 1) if cfg_list else 0.0
        sec_ok = len(ok_list) >= 1 and sec_cov >= float(min_sector_coverage_pct)
        sector_report[sec] = {
            "sector_zh": CN_FUTURES_SECTORS.get(sec, sec),
            "configured": len(cfg_list),
            "valid": len(ok_list),
            "coverage_pct": sec_cov,
            "passed": sec_ok,
        }
        if not sec_ok:
            weak_sectors.append(sec)

    valid_set = set(valid_symbols)
    req_wl = list(required_watchlist_symbols or [])
    missing_watchlist: list[str] = []
    for sym in req_wl:
        if sym in valid_set:
            continue
        # Validate watchlist symbols directly even if they were not part of configured_symbols
        ok_wl, _ = _check_symbol_bars(sym)
        if not ok_wl:
            missing_watchlist.append(sym)
    watchlist_ok = len(missing_watchlist) == 0

    all_passed = bool(global_ok and watchlist_ok and len(weak_sectors) == 0)
    if all_passed:
        quality_status = "complete"
    elif len(valid_symbols) > 0:
        quality_status = "partial"
    else:
        quality_status = "incomplete"

    return {
        "expected_trade_date": exp_iso,
        "quality_status": quality_status,
        "passed": all_passed,
        "global_ok": global_ok,
        "global_coverage_pct": global_cov_pct,
        "valid_count": len(valid_symbols),
        "configured_count": total_cfg,
        "valid_symbols": valid_symbols,
        "missing_or_stale": missing_or_stale,
        "weak_sectors": weak_sectors,
        "sectors": sector_report,
        "watchlist_ok": watchlist_ok,
        "missing_watchlist": missing_watchlist,
    }


# ---------------------------------------------------------------------------
# 4. Pluggable MarketDataProvider Protocol & Built-in Adapters
# ---------------------------------------------------------------------------

class MarketDataProvider(Protocol):
    provider_id: str
    license_scope_id: str
    dataset_id: str
    adjustment_mode: str
    license_policy: CommercialLicensePolicy

    async def fetch_daily_bars_async(
        self,
        symbols: list[str],
        *,
        as_of_date: date | None = None,
    ) -> tuple[dict[str, list[dict[str, Any]]], list[dict[str, str]]]: ...


class SinaInternalResearchProvider:
    """Built-in internal preview provider (strictly allowlisted; self-host group push opt-in only)."""

    provider_id = "sina_inner_futures_public"
    license_scope_id = "internal_research_only"
    dataset_id = "cn_futures_continuous_1d"
    adjustment_mode = "continuous_raw"
    license_policy = INTERNAL_CN_FUTURES_COMMERCIAL_POLICY

    def __init__(self, *, allow_self_host_group_push: bool = False) -> None:
        if allow_self_host_group_push:
            self.license_policy = CommercialLicensePolicy(
                license_class="internal_research_only",
                audience_scope="allowlisted",
                allow_ingest=True,
                allow_store_full_text=False,
                allow_llm_process=False,
                allow_display_in_app=True,
                allow_export=True,
                allow_snapshot_storage=False,
                allow_derived_distribution=True,
                allowed_channels=("h5", "feishu", "email", "wxpusher"),
                allow_cross_tenant_cache=False,
                retention_days=30,
                license_version=1,
                reviewed_at="2026-12-30",
                terms_url="internal://argus/cn-futures-self-host-allowlisted",
            )
        else:
            self.license_policy = INTERNAL_CN_FUTURES_COMMERCIAL_POLICY

    async def fetch_daily_bars_async(
        self,
        symbols: list[str],
        *,
        as_of_date: date | None = None,
    ) -> tuple[dict[str, list[dict[str, Any]]], list[dict[str, str]]]:
        bars_map, errors = await fetch_cn_futures_daily_bars_async(
            symbols,
            max_trade_date=as_of_date,
        )
        # Only mark today's bar `is_final=True` after the 15:20 CST post-close slot;
        # strictly prior historical trading dates are settled final bars.
        now_sh = datetime.now(_SHANGHAI_TZ)
        today_iso = now_sh.date().isoformat()
        post_close = (now_sh.hour, now_sh.minute) >= POST_CLOSE_PRECAPTURE_SLOT
        for sym, rows in bars_map.items():
            for r in rows:
                b_date = str(r.get("date") or "")[:10]
                if "is_final" not in r:
                    r["is_final"] = bool(b_date and (b_date < today_iso or (b_date == today_iso and post_close)))
        return bars_map, errors


class StaticLicensedProvider:
    """Injectable commercial-licensed provider (for Phase 2C-1 delivery tests or licensed vendor wiring)."""

    def __init__(
        self,
        bars_by_symbol: dict[str, list[dict[str, Any]]],
        *,
        provider_id: str = "commercial_vendor_licensed",
        license_scope_id: str = "public_paid_v1",
        dataset_id: str = "cn_futures_continuous_1d",
        adjustment_mode: str = "continuous_raw",
        license_policy: CommercialLicensePolicy | None = None,
        errors: list[dict[str, str]] | None = None,
    ) -> None:
        self.provider_id = provider_id
        self.license_scope_id = license_scope_id
        self.dataset_id = dataset_id
        self.adjustment_mode = adjustment_mode
        self.license_policy = license_policy or make_licensed_commercial_policy()
        self._bars = bars_by_symbol
        self._errors = list(errors or [])

    async def fetch_daily_bars_async(
        self,
        symbols: list[str],
        *,
        as_of_date: date | None = None,
    ) -> tuple[dict[str, list[dict[str, Any]]], list[dict[str, str]]]:
        out: dict[str, list[dict[str, Any]]] = {}
        cutoff = as_of_date.isoformat() if as_of_date is not None else None
        for sym in symbols:
            rows = self._bars.get(sym)
            if not rows:
                continue
            filtered = [dict(r) for r in rows if not cutoff or str(r.get("date", "")) <= cutoff]
            out[sym] = filtered
        return out, list(self._errors)


def _safe_strict_float(val: Any) -> float | None:
    if isinstance(val, bool) or val is None:
        return None
    try:
        f = float(val)
    except (TypeError, ValueError):
        return None
    return f if math.isfinite(f) else None


def _is_valid_https_url(raw_url: str) -> bool:
    cleaned = (raw_url or "").strip()
    if not cleaned or len(cleaned) > 600 or any(c in cleaned for c in ("\r", "\n", "\x00", " ", "\t")):
        return False
    try:
        sp = urlsplit(cleaned)
    except ValueError:
        return False
    return sp.scheme == "https" and bool(sp.netloc) and not sp.username and not sp.password


def _validate_bar_ohlc_strict(raw: dict[str, Any], *, cutoff_iso: str | None = None) -> dict[str, Any] | None:
    """Validate commercial vendor OHLC bar strictly (rejects bools, NaNs, broken OHLC, non-ISO & future dates)."""
    if not isinstance(raw, dict):
        return None
    raw_date = raw.get("date")
    if not isinstance(raw_date, str):
        return None
    b_date = raw_date.strip()
    if len(b_date) != 10 or b_date[4] != "-" or b_date[7] != "-":
        return None
    try:
        date.fromisoformat(b_date)
    except ValueError:
        return None
    if cutoff_iso and b_date > cutoff_iso:
        return None
    o = _safe_strict_float(raw.get("open"))
    h = _safe_strict_float(raw.get("high"))
    lo = _safe_strict_float(raw.get("low"))
    c = _safe_strict_float(raw.get("close"))
    if o is None or h is None or lo is None or c is None:
        return None
    if not all(x > 0 for x in (o, h, lo, c)):
        return None
    if h < max(o, c) or lo > min(o, c) or h < lo:
        return None

    vol_f = _safe_strict_float(raw.get("volume"))
    oi_f = _safe_strict_float(raw.get("open_interest"))
    sett_f = _safe_strict_float(raw.get("settlement"))
    out: dict[str, Any] = {
        "date": b_date,
        "open": o,
        "high": h,
        "low": lo,
        "close": c,
        "volume": vol_f if (vol_f is not None and vol_f >= 0) else None,
        "open_interest": oi_f if (oi_f is not None and oi_f >= 0) else None,
        "settlement": sett_f if (sett_f is not None and sett_f > 0) else c,
    }
    if "is_final" in raw:
        out["is_final"] = raw["is_final"] is True
    return out


class HttpLicensedMarketProvider:
    """Production pluggable commercial-licensed HTTPS JSON market data provider.

    Enforces:
    - HTTPS-only endpoint (no redirects, SSRF-safe `create_safe_async_client` / `safe_async_request`)
    - Strict contract-backed `CommercialLicensePolicy` (fail-closed if expired or misconfigured)
    - Strict OHLC / future-date / explicit `is_final` validation on every returned bar
    """

    def __init__(
        self,
        *,
        provider_id: str,
        endpoint_url: str,
        api_key: str,
        license_policy: CommercialLicensePolicy,
        license_scope_id: str = "commercial_v1",
        dataset_id: str = "cn_futures_continuous_1d",
        adjustment_mode: str = "continuous_raw",
        timeout_seconds: float = 15.0,
        http_transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.provider_id = (provider_id or "").strip() or "commercial_http_provider"
        self.license_scope_id = (license_scope_id or "").strip() or "commercial_v1"
        self.dataset_id = (dataset_id or "").strip() or "cn_futures_continuous_1d"
        self.adjustment_mode = (adjustment_mode or "").strip() or "continuous_raw"
        self.license_policy = license_policy
        self._endpoint_url = (endpoint_url or "").strip()
        self._api_key = (api_key or "").strip()
        self._timeout = max(3.0, float(timeout_seconds))
        self._http_transport = http_transport

    async def fetch_daily_bars_async(
        self,
        symbols: list[str],
        *,
        as_of_date: date | None = None,
    ) -> tuple[dict[str, list[dict[str, Any]]], list[dict[str, str]]]:
        if not self.license_policy.allows_commercial_action("ingest"):
            return {}, [{"symbol": "*", "code": "LICENSE_DENIED"}]
        if not _is_valid_https_url(self._endpoint_url):
            return {}, [{"symbol": "*", "code": "INVALID_HTTPS_ENDPOINT"}]
        if not self._api_key:
            return {}, [{"symbol": "*", "code": "MISSING_API_KEY"}]

        # Reject future as_of_date and share exact cutoff between request and strict response validation!
        today_sh = datetime.now(_SHANGHAI_TZ).date()
        if as_of_date is not None and as_of_date > today_sh:
            return {}, [{"symbol": "*", "code": "FUTURE_AS_OF_DATE"}]
        cutoff_iso = (as_of_date if as_of_date is not None else today_sh).isoformat()
        payload = {
            "dataset_id": self.dataset_id,
            "adjustment_mode": self.adjustment_mode,
            "as_of_date": cutoff_iso,
            "symbols": list(symbols),
        }
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        try:
            if self._http_transport is not None:
                async with httpx.AsyncClient(
                    transport=self._http_transport,
                    timeout=self._timeout,
                    follow_redirects=False,
                ) as cli:
                    resp = await cli.post(self._endpoint_url, headers=headers, json=payload)
            else:
                async with create_safe_async_client(timeout=self._timeout) as cli:
                    resp = await safe_async_request(
                        cli,
                        "POST",
                        self._endpoint_url,
                        headers=headers,
                        json=payload,
                        max_redirects=0,
                    )
        except Exception as exc:
            logger.warning("Commercial provider %s request error: %s", self.provider_id, redact_secrets(str(exc))[:160])
            return {}, [{"symbol": "*", "code": "UPSTREAM_TRANSPORT_ERROR"}]

        if not (200 <= resp.status_code < 300):
            return {}, [{"symbol": "*", "code": f"UPSTREAM_HTTP_{resp.status_code}"}]
        try:
            body = resp.json()
        except Exception:
            return {}, [{"symbol": "*", "code": "UPSTREAM_INVALID_JSON"}]

        raw_map = body.get("bars") if isinstance(body, dict) else None
        if not isinstance(raw_map, dict):
            return {}, [{"symbol": "*", "code": "UPSTREAM_MISSING_BARS"}]

        bars_out: dict[str, list[dict[str, Any]]] = {}
        errors: list[dict[str, str]] = []
        for sym in symbols:
            raw_list = raw_map.get(sym)
            if not isinstance(raw_list, list) or not raw_list:
                errors.append({"symbol": sym, "code": "MISSING_SYMBOL"})
                continue
            by_date: dict[str, dict[str, Any]] = {}
            for item in raw_list:
                cleaned = _validate_bar_ohlc_strict(item, cutoff_iso=cutoff_iso)
                if cleaned is not None:
                    by_date[cleaned["date"]] = cleaned
            if not by_date:
                errors.append({"symbol": sym, "code": "INVALID_OHLC_BARS"})
                continue
            bars_out[sym] = [by_date[d] for d in sorted(by_date.keys())]
        return bars_out, errors


def load_market_provider_from_env(
    *,
    env: dict[str, str] | None = None,
    http_transport: httpx.AsyncBaseTransport | None = None,
) -> MarketDataProvider:
    """Resolve active market-data provider from environment variables (strict fail-closed on commercial misconfig)."""
    src = env if env is not None else os.environ
    mode = (src.get("ARGUS_MARKET_PROVIDER_MODE") or "internal_research").strip().lower()
    if mode in {"", "internal_research", "sina_internal"}:
        self_host_push = (src.get("ARGUS_SELF_HOST_ALLOWLIST_GROUP_PUSH") or "").strip().lower() in {"1", "true", "yes"}
        return SinaInternalResearchProvider(allow_self_host_group_push=self_host_push)

    if mode != "commercial_http":
        return HttpLicensedMarketProvider(
            provider_id="unknown_provider_denied",
            endpoint_url="",
            api_key="",
            license_policy=CommercialLicensePolicy(license_class="denied", allow_ingest=False),
            http_transport=http_transport,
        )

    prov_id = (src.get("ARGUS_MARKET_PROVIDER_ID") or "commercial_http_vendor").strip()
    scope_id = (src.get("ARGUS_MARKET_LICENSE_SCOPE_ID") or "commercial_v1").strip()
    dataset_id = (src.get("ARGUS_MARKET_DATASET_ID") or "cn_futures_continuous_1d").strip()
    adj_mode = (src.get("ARGUS_MARKET_ADJUSTMENT_MODE") or "continuous_raw").strip()
    endpoint = (src.get("ARGUS_MARKET_PROVIDER_URL") or "").strip()
    api_key = (src.get("ARGUS_MARKET_PROVIDER_API_KEY") or "").strip()
    valid_from = (src.get("ARGUS_MARKET_LICENSE_VALID_FROM") or "").strip()
    valid_until = (src.get("ARGUS_MARKET_LICENSE_VALID_UNTIL") or "").strip()
    terms_url = (src.get("ARGUS_MARKET_LICENSE_TERMS_URL") or "").strip()
    audience_raw = (src.get("ARGUS_MARKET_LICENSE_AUDIENCE") or "").strip().lower()
    channels_raw = (src.get("ARGUS_MARKET_LICENSE_CHANNELS") or "").strip().lower()
    retention_raw = (src.get("ARGUS_MARKET_LICENSE_RETENTION_DAYS") or "").strip()
    try:
        retention_days = int(retention_raw) if retention_raw else 0
    except ValueError:
        retention_days = 0
    retention_ok = 1 <= retention_days <= 3650

    valid_endpoint = _is_valid_https_url(endpoint)
    valid_terms = _is_valid_https_url(terms_url)
    valid_audience = audience_raw in {"internal_only", "allowlisted", "public"}
    allowed_ch_set = {"h5", "email", "wxpusher", "feishu", "wechat_oa"}
    # Require explicit non-empty channel list with ZERO unknown channels (never default-grant email!)
    raw_ch_tokens = [c.strip() for c in channels_raw.split(",") if c.strip()]
    channels_ok = bool(raw_ch_tokens) and all(c in allowed_ch_set for c in raw_ch_tokens)
    channels = tuple(dict.fromkeys(raw_ch_tokens)) if channels_ok else ()

    # Require explicit timezone-aware ISO valid_from < valid_until!
    dates_ok = False
    if valid_from and valid_until:
        try:
            dt_from = datetime.fromisoformat(valid_from.replace("Z", "+00:00"))
            dt_until = datetime.fromisoformat(valid_until.replace("Z", "+00:00"))
            dates_ok = (dt_from.tzinfo is not None and dt_until.tzinfo is not None and dt_from < dt_until)
        except ValueError:
            dates_ok = False

    if not (valid_endpoint and valid_terms and api_key and valid_audience and channels_ok and dates_ok and retention_ok):
        logger.warning(
            "Commercial market provider %s misconfigured or missing contract metadata; failing closed (denied)",
            prov_id,
        )
        return HttpLicensedMarketProvider(
            provider_id=prov_id,
            endpoint_url=endpoint,
            api_key="",
            license_scope_id=scope_id,
            dataset_id=dataset_id,
            adjustment_mode=adj_mode,
            license_policy=CommercialLicensePolicy(license_class="denied", allow_ingest=False),
            http_transport=http_transport,
        )

    pol = make_licensed_commercial_policy(
        license_class="commercial_licensed",
        audience_scope=audience_raw,  # type: ignore[arg-type]
        allowed_channels=channels,  # type: ignore[arg-type]
        retention_days=retention_days,
        valid_from=valid_from,
        valid_until=valid_until,
        terms_url=terms_url,
    )
    return HttpLicensedMarketProvider(
        provider_id=prov_id,
        endpoint_url=endpoint,
        api_key=api_key,
        license_scope_id=scope_id,
        dataset_id=dataset_id,
        adjustment_mode=adj_mode,
        license_policy=pol,
        http_transport=http_transport,
    )
