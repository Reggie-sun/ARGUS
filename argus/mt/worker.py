"""ARGUS Route B Multi-Tenant Background Worker (`argus-mt-worker.service`).

Executes three cleanly separated, lease-protected, least-privilege loops:
1. Layer-1 Shared Source Ingestion (`ingest_due_canonical_sources_async`):
   - Fetches due active shared sources (`subscriber_count > 0` OR `is_public_showcase=True`)
     strictly through ARGUS `SafeAsyncTransport` (`horizon_adapter.fetch_source_with_diagnostics`).
   - Enforces default-deny `check_source_license(..., "ingest")` and `store_full_text`.
   - Strictly validates upstream `published_at` timestamps (rejecting future >5m or missing dates
     into `published_at_verified=False` instead of fabricating `NOW()`).
   - Emits append-only `global_item_events` so incremental scoring catches every insert AND revision.
2. Incremental Per-Radar Projection (`project_updated_sources_to_radars`):
   - Discovers impacted `(tenant_id, radar_id)` subscribers via the narrow least-privilege
     `find_active_radars_for_sources` gate (ZERO BYPASSRLS), then scores each radar inside its
     own per-tenant RLS transaction using monotonic `event_seq` cursors.
3. Scheduled Briefing Runner (`run_due_briefing_schedules_async`):
   - Discovers due schedules via `list_due_briefing_jobs` (ZERO BYPASSRLS) and executes each
     radar briefing via the crash-safe `tenant_briefing_jobs` state machine.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import logging
import os
import socket
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Awaitable, Callable

import httpx

from ..config import SourceConfig, resolve_aurelis_api_key
from ..horizon_adapter import canonicalize_url, fetch_source_with_diagnostics
from ..models import Item
from ..security import redact_secrets
from .briefings import (
    BriefingBusyError,
    BriefingUsageUnknownError,
    compute_next_schedule_run_utc,
    generate_radar_briefing_async,
)
from .catalog import check_source_license, seed_catalog_into_store
from .llm_gateway import AURELIS_CANONICAL_BASE_URL, AURELIS_DEFAULT_MODEL, KeyEncryptionError, TenantKeyCipher
from .market_automation import (
    MarketAutomationStore,
    deliver_briefing_to_radar_targets_async,
    flush_due_briefing_deliveries_async,
    flush_due_delivery_outbox_async,
    ingest_shared_market_snapshot_async,
    run_due_market_automations_async,
)
from .market_calendar import (
    ChinaFuturesTradingCalendar,
    CommercialLicensePolicy,
    MarketDataProvider,
    SinaInternalResearchProvider,
    load_market_provider_from_env,
)
from .market_delivery import EmailDeliveryAdapter, FeishuDeliveryAdapter, WxPusherDeliveryAdapter
from .onboarding import score_events_for_radar_incremental
from .store import MultiTenantStore, QuotaExceededError, StaleFencingTokenError

logger = logging.getLogger(__name__)

FetcherFn = Callable[[SourceConfig, int, float], Awaitable[tuple[list[Item], list[str]]]]


async def _default_fetcher(cfg: SourceConfig, hours: int, timeout: float) -> tuple[list[Item], list[str]]:
    return await fetch_source_with_diagnostics(cfg, hours=hours, timeout=timeout)


def validate_item_published_timestamp(
    raw_published_at: str,
    *,
    now_utc: datetime | None = None,
    max_future_skew_seconds: int = 300,
) -> tuple[str, str, bool]:
    """Strictly parse and validate upstream published_at without fabricating NOW() as verified.

    Returns `(effective_iso_utc, status, verified)` where `status` is one of:
    - `'verified'`       -> valid UTC timestamp <= now + 5m
    - `'missing'`        -> upstream omitted timestamp
    - `'future_clamped'` -> upstream timestamp exceeded future skew; clamped & NOT verified
    - `'parse_error'`    -> unparseable date string (e.g. malformed RSS date)
    """
    ref_utc = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)
    raw = (raw_published_at or "").strip()
    if not raw:
        return ref_utc.isoformat(), "missing", False
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00").replace(" ", "T"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
    except ValueError:
        return ref_utc.isoformat(), "parse_error", False

    if dt > ref_utc + timedelta(seconds=max_future_skew_seconds):
        return ref_utc.isoformat(), "future_clamped", False
    if dt.year < 1990:
        return ref_utc.isoformat(), "parse_error", False
    return dt.replace(microsecond=0).isoformat(), "verified", True


def _compute_backoff_minutes(base_interval: int, consecutive_failures: int) -> int:
    base = max(15, int(base_interval or 60))
    exp = min(max(0, int(consecutive_failures)), 3)
    return min(base * (2**exp), 360)


async def ingest_due_canonical_sources_async(
    store: MultiTenantStore,
    *,
    owner_id: str,
    fetcher: FetcherFn | None = None,
    max_concurrency: int = 4,
    fetch_hours: int = 96,
    timeout_seconds: float = 18.0,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Lease-protected Layer-1 shared source ingestion emitting append-only global_item_events."""
    ref_utc = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)
    token = store.acquire_worker_lease("layer1_ingest", owner_id, ttl_seconds=240)
    if token is None:
        return {"skipped": True, "reason": "lease_held", "updated_source_ids": [], "ingested_items": 0}

    eff_fetcher = fetcher or _default_fetcher
    updated_sources: list[str] = []
    ingested_count = 0
    failed_sources: list[dict[str, str]] = []
    license_skipped: list[str] = []

    try:
        due_sources = store.list_due_canonical_sources(now_iso=ref_utc.isoformat(), limit=40)
        sem = asyncio.Semaphore(max(1, min(int(max_concurrency), 8)))

        async def _ingest_one(src: dict[str, Any]) -> None:
            nonlocal ingested_count
            src_id = str(src["canonical_source_id"])
            lic = src.get("license_policy") or {}
            interval_min = int(src.get("fetch_interval_minutes") or 60)

            if not check_source_license(lic, "ingest"):
                license_skipped.append(src_id)
                next_at = (ref_utc + timedelta(minutes=interval_min)).isoformat()
                store.record_canonical_source_fetch_result(
                    src_id, ok=False, item_count=0, error="blocked_by_license_policy", next_fetch_at=next_at
                )
                return

            allow_full_text = check_source_license(lic, "store_full_text")
            cfg = SourceConfig(
                kind=str(src["kind"]),
                name=str(src["name"]),
                url=str(src.get("url") or ""),
                repo=str(src.get("repo") or ""),
                channel=str(src.get("channel") or ""),
                max_items=25,
                extract_full_text=allow_full_text,
                tags=list(src.get("tags") or []),
            )
            async with sem:
                try:
                    items, partial_errs = await eff_fetcher(cfg, fetch_hours, timeout_seconds)
                except Exception as exc:
                    err_msg = redact_secrets(f"{type(exc).__name__}: {exc}")[:300]
                    backoff_min = _compute_backoff_minutes(interval_min, int(src.get("consecutive_failures") or 0) + 1)
                    next_at = (ref_utc + timedelta(minutes=backoff_min)).isoformat()
                    store.record_canonical_source_fetch_result(
                        src_id, ok=False, item_count=0, error=err_msg, next_fetch_at=next_at
                    )
                    failed_sources.append({"source_id": src_id, "error": err_msg})
                    return

                src_new_or_revised = 0
                for it in items:
                    canon_url = canonicalize_url(it.url) if it.url else ""
                    meta = it.metadata if isinstance(it.metadata, dict) else {}
                    raw_guid = str(meta.get("guid") or meta.get("id") or meta.get("entry_id") or "").strip()[:300]
                    eff_pub, pub_status, pub_verified = validate_item_published_timestamp(
                        it.published_at, now_utc=ref_utc
                    )
                    summary_raw = (it.summary or it.content or "").strip()
                    excerpt_cap = 1600 if allow_full_text else 360
                    summary_clean = summary_raw[:excerpt_cap]
                    fp = hashlib.sha256(
                        f"{it.title.strip().lower()}|{summary_clean}".encode("utf-8", "ignore")
                    ).hexdigest()[:32]

                    res = store.upsert_global_item(
                        item_id=it.item_id,
                        canonical_source_id=src_id,
                        source_name=str(src["name"]),
                        source_type=str(src["kind"]),
                        title=it.title[:400],
                        url=it.url[:1000],
                        summary_zh="",
                        summary_en=summary_clean,
                        entities=[],
                        tags=list(dict.fromkeys(list(src.get("tags") or []) + list(it.tags or [])))[:15],
                        is_public_showcase=bool(src.get("is_public_showcase")),
                        published_at=eff_pub,
                        source_origin="live",
                        raw_published_at=str(it.published_at or ""),
                        published_at_status=pub_status,
                        published_at_verified=pub_verified,
                        native_guid=raw_guid,
                        canonical_url=canon_url,
                        content_fingerprint=fp,
                    )
                    if res.get("event_type") in {"insert", "revise"}:
                        src_new_or_revised += 1
                        ingested_count += 1

                if src_new_or_revised > 0:
                    updated_sources.append(src_id)

                next_at = (ref_utc + timedelta(minutes=interval_min)).isoformat()
                err_note = "; ".join(partial_errs)[:300] if partial_errs else ""
                store.record_canonical_source_fetch_result(
                    src_id,
                    ok=(len(items) > 0 or not partial_errs),
                    item_count=len(items),
                    error=err_note,
                    next_fetch_at=next_at,
                )

        await asyncio.gather(*(_ingest_one(s) for s in due_sources))
    finally:
        store.release_worker_lease("layer1_ingest", owner_id, token)

    return {
        "skipped": False,
        "due_sources": len(due_sources),
        "updated_source_ids": sorted(set(updated_sources)),
        "ingested_items": ingested_count,
        "failed_sources": failed_sources,
        "license_skipped": license_skipped,
    }


def project_updated_sources_to_radars(
    store: MultiTenantStore,
    updated_source_ids: list[str],
    *,
    page_size: int = 500,
) -> dict[str, Any]:
    """Incrementally project newly inserted/revised Layer-1 items to ALL subscribed radars via keyset pagination."""
    if not updated_source_ids:
        return {"radars_updated": 0, "items_scored": 0, "failed_radars": []}

    seen_pairs: set[tuple[str, str]] = set()
    targets: list[tuple[str, str]] = []
    # Chunk sources to <=100 per call and paginate keyset (after_tenant_id, after_radar_id) with zero 500-radar cap!
    for i in range(0, len(updated_source_ids), 100):
        chunk = updated_source_ids[i : i + 100]
        after_tid = ""
        after_rid = ""
        while True:
            page = store.find_active_radars_for_sources(
                chunk,
                limit=page_size,
                after_tenant_id=after_tid,
                after_radar_id=after_rid,
            )
            if not page:
                break
            for pair in page:
                if pair not in seen_pairs:
                    seen_pairs.add(pair)
                    targets.append(pair)
            after_tid, after_rid = page[-1]
            if len(page) < page_size:
                break

    radars_updated = 0
    total_scored = 0
    failed_radars: list[dict[str, str]] = []
    for tenant_id, radar_id in targets:
        try:
            cnt = score_events_for_radar_incremental(
                store,
                tenant_id,
                radar_id,
                only_source_ids=updated_source_ids,
            )
            radars_updated += 1
            total_scored += cnt
        except Exception as exc:
            logger.warning("Incremental scoring failed for %s/%s: %s", tenant_id, radar_id, type(exc).__name__)
            failed_radars.append({"tenant_id": tenant_id, "radar_id": radar_id, "error": type(exc).__name__})
    return {"radars_updated": radars_updated, "items_scored": total_scored, "failed_radars": failed_radars}


def _resolve_worker_tenant_llm(
    store: MultiTenantStore,
    tenant_id: str,
    *,
    key_cipher: TenantKeyCipher,
    platform_aurelis_key: str,
    llm_transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any] | None:
    cfg = store.get_tenant_llm_config(tenant_id)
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


async def run_due_briefing_schedules_async(
    store: MultiTenantStore,
    *,
    owner_id: str,
    key_cipher: TenantKeyCipher | None = None,
    platform_aurelis_key: str = "",
    llm_transport: httpx.AsyncBaseTransport | None = None,
    email_adapter: EmailDeliveryAdapter | None = None,
    wxpusher_adapter: WxPusherDeliveryAdapter | None = None,
    feishu_adapter: FeishuDeliveryAdapter | None = None,
    official_origin: str | None = None,
    allowed_origins: tuple[str, ...] | None = None,
    auto_deliver: bool = True,
    now_utc: datetime | None = None,
    limit: int = 30,
) -> dict[str, Any]:
    """Discover due tenant schedules via narrow gate, generate briefings, and auto-deliver to bound channels."""
    ref_utc = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)
    token = store.acquire_worker_lease("briefing_scheduler", owner_id, ttl_seconds=240)
    if token is None:
        return {"skipped": True, "reason": "lease_held", "processed": 0}

    cipher = key_cipher or TenantKeyCipher()
    auto_store = MarketAutomationStore(store) if auto_deliver else None
    processed = 0
    generated = 0
    replayed = 0
    deliveries_accepted = 0
    deliveries_failed = 0
    errors: list[dict[str, str]] = []

    try:
        due_jobs = store.list_due_briefing_jobs(now_iso=ref_utc.isoformat(), limit=limit)
        for item in due_jobs:
            tenant_id = item["tenant_id"]
            radar_id = item["radar_id"]
            kind = item["kind"]
            processed += 1

            schedules = store.list_briefing_schedules(tenant_id, radar_id)
            sched = next((s for s in schedules if s["kind"] == kind and s.get("enabled")), None)
            if sched is None:
                continue

            next_run = compute_next_schedule_run_utc(
                kind=kind,
                timezone_name=str(sched["timezone"]),
                run_hour=int(sched["run_hour"]),
                run_weekday=int(sched["run_weekday"]),
                after_utc=ref_utc,
            )
            use_llm = bool(sched.get("use_llm", True))
            llm_rt = (
                _resolve_worker_tenant_llm(
                    store,
                    tenant_id,
                    key_cipher=cipher,
                    platform_aurelis_key=platform_aurelis_key,
                    llm_transport=llm_transport,
                )
                if use_llm
                else None
            )
            try:
                res = await generate_radar_briefing_async(
                    store=store,
                    tenant_id=tenant_id,
                    radar_id=radar_id,
                    kind=kind,
                    trigger_source="scheduled",
                    timezone_name=str(sched["timezone"]),
                    use_llm=use_llm,
                    llm_runtime=llm_rt,
                    window_mode="latest_complete",
                    now_utc=ref_utc,
                    schedule_next_run_at=next_run,
                )
                if res.get("replayed"):
                    replayed += 1
                else:
                    generated += 1

                # Always run idempotent delivery/compensation for ANY ready briefing (both fresh AND replayed)
                # so transient push failures or pre-generated windows never suffer permanent missed delivery,
                # while `tenant_briefing_deliveries` guarantees strict at-most-once delivery & bounded retries.
                brief_obj = res.get("briefing") or {}
                brief_id = str(brief_obj.get("briefing_id") or "")
                if auto_store is not None and brief_id and brief_obj.get("status") == "ready":
                    try:
                        dres = await deliver_briefing_to_radar_targets_async(
                            auto_store,
                            tenant_id=tenant_id,
                            radar_id=radar_id,
                            briefing_id=brief_id,
                            cipher=cipher,
                            email_adapter=email_adapter,
                            wxpusher_adapter=wxpusher_adapter,
                            feishu_adapter=feishu_adapter,
                            official_origin=official_origin,
                            allowed_origins=allowed_origins,
                            retry_failed=True,
                            now_utc=ref_utc,
                        )
                        deliveries_accepted += int(dres.get("accepted") or 0)
                        deliveries_failed += (
                            int(dres.get("retryable_failed") or 0)
                            + int(dres.get("terminal_failed") or 0)
                            + int(dres.get("unknown_outcome") or 0)
                            + int(dres.get("recovered_unknown") or 0)
                        )
                    except Exception as del_exc:
                        logger.warning(
                            "Auto briefing delivery failed for %s/%s/%s: %s",
                            tenant_id,
                            radar_id,
                            brief_id,
                            type(del_exc).__name__,
                        )
                        deliveries_failed += 1
            except (BriefingBusyError, BriefingUsageUnknownError, QuotaExceededError, StaleFencingTokenError) as exc:
                errors.append({"tenant_id": tenant_id, "radar_id": radar_id, "kind": kind, "error": str(exc)[:200]})
            except Exception as exc:
                errors.append(
                    {
                        "tenant_id": tenant_id,
                        "radar_id": radar_id,
                        "kind": kind,
                        "error": redact_secrets(f"{type(exc).__name__}: {exc}")[:200],
                    }
                )
    finally:
        store.release_worker_lease("briefing_scheduler", owner_id, token)

    # Independent retry & expired-lease recovery pass across ALL previously generated briefings
    # so transient failures recover promptly once backoff expires without waiting for the next schedule!
    retry_flush: dict[str, Any] = {}
    if auto_store is not None:
        retry_flush = await flush_due_briefing_deliveries_async(
            auto_store,
            cipher=cipher,
            email_adapter=email_adapter,
            wxpusher_adapter=wxpusher_adapter,
            feishu_adapter=feishu_adapter,
            official_origin=official_origin,
            allowed_origins=allowed_origins,
            owner_id=owner_id,
            now_utc=ref_utc,
        )
        deliveries_accepted += int(retry_flush.get("accepted") or 0)
        deliveries_failed += (
            int(retry_flush.get("retryable_failed") or 0)
            + int(retry_flush.get("terminal_failed") or 0)
            + int(retry_flush.get("unknown_outcome") or 0)
            + int(retry_flush.get("recovered_unknown") or 0)
        )

    return {
        "skipped": False,
        "processed": processed,
        "generated": generated,
        "replayed": replayed,
        "deliveries_accepted": deliveries_accepted,
        "deliveries_failed": deliveries_failed,
        "delivery_retry_flush": retry_flush,
        "errors": errors,
    }


async def run_worker_tick_async(
    store: MultiTenantStore,
    *,
    owner_id: str | None = None,
    fetcher: FetcherFn | None = None,
    key_cipher: TenantKeyCipher | None = None,
    platform_aurelis_key: str | None = None,
    llm_transport: httpx.AsyncBaseTransport | None = None,
    market_provider: MarketDataProvider | None = None,
    market_calendar: ChinaFuturesTradingCalendar | None = None,
    email_adapter: EmailDeliveryAdapter | None = None,
    wxpusher_adapter: WxPusherDeliveryAdapter | None = None,
    feishu_adapter: FeishuDeliveryAdapter | None = None,
    allowed_internal_market_tenants: set[str] | None = None,
    delivery_server_secret: str | None = None,
    run_market_automation: bool = False,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Execute one full worker cycle: Layer-1 ingest -> incremental projection -> scheduled briefings
    -> optional Phase 2C-1 shared market snapshot + automated daily reports + Outbox delivery flush.
    """
    oid = owner_id or f"{socket.gethostname()}-{uuid.uuid4().hex[:6]}"
    p_key = platform_aurelis_key if platform_aurelis_key is not None else resolve_aurelis_api_key()
    seed_catalog_into_store(store)

    ingest_res = await ingest_due_canonical_sources_async(
        store,
        owner_id=oid,
        fetcher=fetcher,
        now_utc=now_utc,
    )
    # Also project any active shared sources that have persisted events (handles prior failed-radar recovery cleanly!)
    updated_ids = list(ingest_res.get("updated_source_ids") or [])
    all_active_with_events = store.list_canonical_sources_with_events(limit=100)
    proj_source_ids = sorted(set(updated_ids) | set(all_active_with_events))
    proj_res = project_updated_sources_to_radars(store, proj_source_ids)
    sched_res = await run_due_briefing_schedules_async(
        store,
        owner_id=oid,
        key_cipher=key_cipher,
        platform_aurelis_key=p_key,
        llm_transport=llm_transport,
        email_adapter=email_adapter,
        wxpusher_adapter=wxpusher_adapter,
        feishu_adapter=feishu_adapter,
        now_utc=now_utc,
    )

    out: dict[str, Any] = {
        "owner_id": oid,
        "ingest": ingest_res,
        "projection": proj_res,
        "schedules": sched_res,
    }
    if run_market_automation or market_provider is not None:
        auto_store = MarketAutomationStore(store)
        eff_provider: MarketDataProvider = market_provider or load_market_provider_from_env()
        eff_cal = market_calendar or ChinaFuturesTradingCalendar.from_env_or_builtin()
        eff_cipher = key_cipher or TenantKeyCipher()
        eff_email = email_adapter or EmailDeliveryAdapter()
        eff_wx = wxpusher_adapter or WxPusherDeliveryAdapter()
        eff_feishu = feishu_adapter or FeishuDeliveryAdapter()
        if allowed_internal_market_tenants is not None:
            allow_set = set(allowed_internal_market_tenants)
        else:
            raw_allow = os.getenv("ARGUS_CN_FUTURES_ALLOWED_TENANTS", "")
            allow_set = {t.strip() for t in raw_allow.split(",") if t.strip()}

        snap_res = await ingest_shared_market_snapshot_async(
            auto_store, eff_provider, calendar=eff_cal, owner_id=oid, now_utc=now_utc
        )
        auto_res = await run_due_market_automations_async(
            auto_store,
            eff_provider,
            calendar=eff_cal,
            owner_id=oid,
            allowed_internal_tenants=allow_set,
            now_utc=now_utc,
        )
        outbox_res = await flush_due_delivery_outbox_async(
            auto_store,
            cipher=eff_cipher,
            email_adapter=eff_email,
            wxpusher_adapter=eff_wx,
            feishu_adapter=eff_feishu,
            live_provider_policies={eff_provider.provider_id: eff_provider.license_policy},
            allowed_internal_tenants=allow_set,
            server_secret=delivery_server_secret,
            owner_id=oid,
            now_utc=now_utc,
        )
        out["market_snapshot"] = snap_res
        out["market_automation"] = auto_res
        out["delivery_outbox"] = outbox_res
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ARGUS Route B Multi-Tenant Background Worker")
    parser.add_argument("--database-url", default=os.getenv("ARGUS_MT_DATABASE_URL", "sqlite:///data/argus_mt.sqlite3"))
    parser.add_argument("--interval", type=int, default=300, help="Seconds between worker ticks (min 30)")
    parser.add_argument("--once", action="store_true", help="Run a single worker tick and exit")
    parser.add_argument(
        "--enable-market-automation",
        action="store_true",
        default=os.getenv("ARGUS_MT_ENABLE_MARKET_AUTOMATION", "").strip().lower() in {"1", "true", "yes"},
        help="Run Phase 2C-1 shared market snapshot, per-tenant automation & Outbox delivery loops",
    )
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    store = MultiTenantStore(args.database_url)
    owner_id = f"{socket.gethostname()}-{os.getpid()}"

    async def _loop() -> None:
        interval = max(30, int(args.interval))
        while True:
            report = await run_worker_tick_async(
                store,
                owner_id=owner_id,
                run_market_automation=bool(args.enable_market_automation),
            )
            logger.info(
                "MT worker tick complete: ingested=%s updated_sources=%s radars=%s briefings=%s mkt_gen=%s outbox_acc=%s",
                report["ingest"].get("ingested_items", 0),
                len(report["ingest"].get("updated_source_ids", [])),
                report["projection"].get("radars_updated", 0),
                report["schedules"].get("generated", 0),
                (report.get("market_automation") or {}).get("generated", 0),
                (report.get("delivery_outbox") or {}).get("accepted", 0),
            )
            if args.once:
                break
            await asyncio.sleep(interval)

    try:
        asyncio.run(_loop())
    finally:
        store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
