"""Reliable Async SQLite Outbox Delivery Engine for ARGUS.

Supports:
- Native async flushing (flush_async) so async pipelines/FastAPI NEVER nest asyncio.run().
- Atomic item + outbox entry construction (build_item_outbox_entries) for single-transaction commits.
- Lease-owner verification on every outbox state transition.
- Strict 0600 file permission enforcement on ntfy & Apprise secret files.
- Unique non-colliding Obsidian brief archive filenames keyed by kind + window_key.
- P0 instant push, P1 periodic digest, P2 daily/weekly/monthly brief.
- Authenticated self-hosted ntfy (UTF-8 byte-capped JSON), caronc/apprise, SSRF-safe Webhook, Obsidian Vault.
- Quiet Hours (DND) with configurable P0 bypass, hourly/daily rate limits, exponential backoff, dead-lettering.
"""

from __future__ import annotations

import asyncio
import base64
import fcntl
import hashlib
import inspect
import json
import logging
import re
import socket
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

import httpx

from .i18n import normalize_language, resolve_item_summary, resolve_item_title
from .models import DeliveryPolicy, Item, utc_now
from .security import (
    USER_AGENT,
    SecurityError,
    create_safe_async_client,
    read_secret_file,
    redact_secrets,
    resolve_and_validate_host,
    safe_async_request,
    validate_http_url_syntax,
)
from .store import Store

logger = logging.getLogger(__name__)

_DB_FLUSH_LOCKS_GUARD = threading.Lock()
_DB_FLUSH_LOCKS: dict[str, threading.Lock] = {}


def _get_db_flush_lock(db_path: Path) -> threading.Lock:
    key = str(Path(db_path).resolve())
    with _DB_FLUSH_LOCKS_GUARD:
        lock = _DB_FLUSH_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _DB_FLUSH_LOCKS[key] = lock
        return lock


class DeliveryError(RuntimeError):
    """Raised when a delivery backend fails."""


def render_item(item: Item, *, lang: str = "zh-CN") -> str:
    eff_lang = normalize_language(lang)
    disp_title = resolve_item_title(item, eff_lang)
    if eff_lang == "en":
        lines = [
            f"[{item.priority_tier} | {item.score:.1f}] {disp_title}",
            f"Source: {item.source}",
            f"URL: {item.url}",
        ]
        summary = resolve_item_summary(item, "en", max_len=1200) or item.summary
        if summary:
            lines.extend(["", summary])
        return "\n".join(lines)

    lines = [
        f"【{item.priority_tier} | {item.score:.1f}】{disp_title}",
        f"来源：{item.source}",
        f"原文：{item.url}",
    ]
    if item.summary:
        lines.extend(["", item.summary])
    return "\n".join(lines)


def _parse_hhmm(value: str) -> tuple[int, int]:
    parts = value.strip().split(":")
    return int(parts[0]) % 24, int(parts[1]) % 60


def is_in_quiet_hours(policy: DeliveryPolicy, now_utc: datetime | None = None) -> tuple[bool, datetime]:
    """Return (is_quiet, next_resume_utc) evaluated in policy.timezone."""
    tz = ZoneInfo(policy.timezone)
    now_local = (now_utc or datetime.now(timezone.utc)).astimezone(tz)
    sh, sm = _parse_hhmm(policy.quiet_hours_start)
    eh, em = _parse_hhmm(policy.quiet_hours_end)
    start_m = sh * 60 + sm
    end_m = eh * 60 + em
    cur_m = now_local.hour * 60 + now_local.minute

    if start_m == end_m:
        return False, now_local.astimezone(timezone.utc)

    if start_m < end_m:
        in_quiet = start_m <= cur_m < end_m
        resume_local = now_local.replace(hour=eh, minute=em, second=0, microsecond=0)
    else:
        in_quiet = cur_m >= start_m or cur_m < end_m
        if cur_m >= start_m:
            resume_local = (now_local + timedelta(days=1)).replace(hour=eh, minute=em, second=0, microsecond=0)
        else:
            resume_local = now_local.replace(hour=eh, minute=em, second=0, microsecond=0)

    return in_quiet, resume_local.astimezone(timezone.utc)


def _slugify(value: str, limit: int = 48) -> str:
    cleaned = re.sub(r"[^\w\u4e00-\u9fff-]+", "-", value.strip().lower()).strip("-")
    return (cleaned or "intel")[:limit]


def export_obsidian_card(item: Item, obsidian_dir: Path, *, lang: str = "zh-CN") -> Path:
    """Write a traceable YAML-frontmatter Markdown intelligence card for Obsidian."""
    eff_lang = normalize_language(lang)
    cards_dir = obsidian_dir / "cards"
    cards_dir.mkdir(parents=True, exist_ok=True)
    date_part = (item.collected_at or utc_now())[:10]
    disp_title = resolve_item_title(item, eff_lang)
    filename = f"{date_part}-{item.priority_tier.lower()}-{_slugify(disp_title)}-{item.item_id[:8]}.md"
    path = cards_dir / filename

    analysis = item.analysis or {}
    tags_yaml = ", ".join(f'"{t}"' for t in item.tags[:10])
    cluster_link = f"[[{item.cluster_id}]]" if item.cluster_id else ("Unclustered" if eff_lang == "en" else "未聚类")
    cluster_lbl = "Event Cluster" if eff_lang == "en" else "事件聚类"
    mode_lbl = "Analysis Mode" if eff_lang == "en" else "分析模式"
    body = (
        f"---\n"
        f'id: "{item.item_id}"\n'
        f'title: "{disp_title.replace(chr(34), chr(39))}"\n'
        f'original_title: "{item.title.replace(chr(34), chr(39))}"\n'
        f'language: "{eff_lang}"\n'
        f'source: "{item.source.replace(chr(34), chr(39))}"\n'
        f'source_type: "{item.source_type}"\n'
        f'url: "{item.url}"\n'
        f'published_at: "{item.published_at}"\n'
        f'collected_at: "{item.collected_at}"\n'
        f'priority: "{item.priority_tier}"\n'
        f"score: {item.score:.2f}\n"
        f'cluster: "{item.cluster_id}"\n'
        f"tags: [{tags_yaml}]\n"
        f"---\n\n"
        f"# {disp_title}\n\n"
        f"- **{cluster_lbl}**: {cluster_link}\n"
        f"- **{mode_lbl}**: `{analysis.get('analysis_mode', 'llm')}`\n\n"
        f"{item.summary or item.content}\n"
    )
    path.write_text(body, encoding="utf-8")
    return path


def export_obsidian_brief(markdown: str, obsidian_dir: Path, kind: str = "daily", window_key: str = "") -> Path:
    """Write a collision-free period/digest Markdown brief using slug + deterministic SHA-256 suffix."""
    briefs_dir = obsidian_dir / "briefs"
    briefs_dir.mkdir(parents=True, exist_ok=True)
    raw_kind = (kind or "daily").strip()
    raw_win = (window_key or datetime.now(timezone.utc).strftime("%Y-%m-%d-%H%M%S")).strip()
    safe_kind = _slugify(raw_kind, 24)
    safe_win = _slugify(raw_win, 40)
    uniq_hash = hashlib.sha256(f"{raw_kind}|{raw_win}".encode("utf-8")).hexdigest()[:8]
    path = briefs_dir / f"argus-{safe_kind}-{safe_win}-{uniq_hash}.md"
    path.write_text(markdown, encoding="utf-8")
    return path


def _load_ntfy_auth_header(auth_file: str) -> dict[str, str]:
    raw = read_secret_file(auth_file, require_strict_mode=True)
    if not raw:
        return {}
    if raw.startswith("tk_"):
        return {"Authorization": f"Bearer {raw}"}
    if ":" in raw:
        encoded = base64.b64encode(raw.encode("utf-8")).decode("ascii")
        return {"Authorization": f"Basic {encoded}"}
    return {"Authorization": f"Bearer {raw}"}


def _truncate_utf8(text: str, max_bytes: int) -> str:
    raw = (text or "").encode("utf-8")
    if len(raw) <= max_bytes:
        return text or ""
    return raw[:max_bytes].decode("utf-8", errors="ignore").rstrip() + "…"


async def send_ntfy_message_async(policy: DeliveryPolicy, payload: dict[str, Any]) -> None:
    """Async UTF-8 byte-capped JSON publish to authenticated self-hosted or remote ntfy."""
    base = policy.ntfy_base_url.strip().rstrip("/")
    topic = policy.ntfy_topic.strip().strip("/")
    if not base or not topic:
        raise DeliveryError("ntfy_base_url or ntfy_topic is not configured")
    parsed = urlsplit(base)
    host = (parsed.hostname or "").lower()
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    tier = str(payload.get("priority_tier", "P2"))
    ntfy_priority = 5 if tier == "P0" else (4 if tier == "P1" else 3)
    tags = ["rotating_light", "newspaper"] if tier == "P0" else ["newspaper"]
    title = _truncate_utf8(str(payload.get("title") or f"ARGUS {tier} Intelligence").strip(), 200)
    body = _truncate_utf8(str(payload.get("body") or "").strip(), 3400) or title
    click_url = str(payload.get("url") or "").strip()

    json_body: dict[str, Any] = {
        "topic": topic,
        "title": title,
        "message": body,
        "priority": ntfy_priority,
        "tags": tags,
        "markdown": True,
    }
    if click_url.startswith(("http://", "https://")):
        json_body["click"] = click_url

    headers = {
        "Content-Type": "application/json",
        "User-Agent": USER_AGENT,
        **_load_ntfy_auth_header(policy.ntfy_auth_file),
    }

    allow_local = {(host, port)} if host in {"127.0.0.1", "localhost", "ntfy"} else None
    raw_bytes = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
    try:
        if allow_local:
            async with httpx.AsyncClient(timeout=policy.timeout_seconds, follow_redirects=False, trust_env=False) as cli:
                resp = await cli.post(base, content=raw_bytes, headers=headers)
        else:
            async with create_safe_async_client(timeout=policy.timeout_seconds) as cli:
                resp = await safe_async_request(cli, "POST", base, headers=headers, content=raw_bytes)
        if resp.status_code >= 400:
            raise DeliveryError(f"ntfy HTTP {resp.status_code}")
    except DeliveryError:
        raise
    except Exception as exc:
        raise DeliveryError(f"ntfy failed: {type(exc).__name__}: {redact_secrets(str(exc))[:140]}") from exc


def resolve_webhook_url(policy: DeliveryPolicy) -> str:
    """Read Webhook URL from strict 0600 secret file first, falling back to policy.webhook_url for env/tests."""
    from_file = read_secret_file(policy.webhook_url_file, require_strict_mode=True).strip()
    if from_file:
        return from_file
    return (policy.webhook_url or "").strip()


async def send_webhook_message_async(
    policy: DeliveryPolicy,
    payload: dict[str, Any],
    *,
    allow_localhost_ports: set[tuple[str, int]] | None = None,
) -> None:
    """Async SSRF-safe JSON Webhook delivery (zero nested asyncio.run)."""
    url = resolve_webhook_url(policy)
    if not url:
        raise DeliveryError("webhook_url is not configured")
    data = json.dumps({"event": "argus.intelligence", "payload": payload}, ensure_ascii=False).encode("utf-8")
    try:
        async with create_safe_async_client(
            timeout=policy.timeout_seconds, allow_localhost_ports=allow_localhost_ports
        ) as cli:
            resp = await safe_async_request(
                cli,
                "POST",
                url,
                headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
                content=data,
                allow_localhost_ports=allow_localhost_ports,
            )
        if resp.status_code >= 400:
            raise DeliveryError(f"webhook HTTP {resp.status_code}")
    except DeliveryError:
        raise
    except Exception as exc:
        raise DeliveryError(f"webhook failed: {type(exc).__name__}: {redact_secrets(str(exc))[:140]}") from exc


ALLOWED_APPRISE_SCHEMES = frozenset({
    "tgram", "mailto", "mailtos", "slack", "discord", "feishu", "lark",
    "wxwork", "dingtalk", "ntfy", "ntfys", "bark", "gotify", "gotifys",
    "pushover", "pover", "json", "jsons",
})
_APPRISE_HTTP_EQUIV_SCHEMES = frozenset({"json", "jsons", "ntfy", "ntfys", "gotify", "gotifys"})


async def validate_apprise_urls_async(urls: list[str]) -> list[str]:
    """Validate Apprise URLs against safe scheme allowlist and public-IP SSRF checks (used at BOTH save and send time)."""
    cleaned: list[str] = []
    for raw_ln in urls:
        ln = raw_ln.strip()
        if not ln or ln.startswith("#"):
            continue
        if "://" not in ln:
            raise ValueError("Apprise 通道行必须为合法 scheme://... 格式")
        scheme = ln.split("://", 1)[0].lower()
        if scheme not in ALLOWED_APPRISE_SCHEMES:
            raise ValueError(f"不支持或禁止的 Apprise 协议: {scheme}")
        if scheme in _APPRISE_HTTP_EQUIV_SCHEMES:
            http_equiv = ("https://" if scheme.endswith("s") else "http://") + ln.split("://", 1)[1]
            _, host, port = validate_http_url_syntax(http_equiv, allow_localhost_ports=None)
            await resolve_and_validate_host(host, port, allow_localhost_ports=None)
        cleaned.append(ln)
    return cleaned


def _send_apprise_sync(urls: list[str], payload: dict[str, Any]) -> None:
    if not urls:
        raise DeliveryError("No Apprise URLs configured")
    import apprise

    apobj = apprise.Apprise()
    for u in urls:
        apobj.add(u)
    ok = apobj.notify(
        title=str(payload.get("title") or "ARGUS Intelligence")[:180],
        body=str(payload.get("body") or "")[:3800],
    )
    if not ok:
        raise DeliveryError("Apprise notify returned False")


async def send_apprise_message_async(policy: DeliveryPolicy, payload: dict[str, Any]) -> None:
    raw = read_secret_file(policy.apprise_urls_file, require_strict_mode=True)
    raw_lines = [ln.strip() for ln in raw.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    if not raw_lines:
        raise DeliveryError("No Apprise URLs configured")
    try:
        validated = await validate_apprise_urls_async(raw_lines)
    except (ValueError, SecurityError) as exc:
        raise DeliveryError(f"Apprise URL rejected at send time: {redact_secrets(str(exc))[:140]}") from exc
    await asyncio.to_thread(_send_apprise_sync, validated, payload)


def channel_status_summary(policy: DeliveryPolicy) -> dict[str, Any]:
    """Return strictly secret-redacted external notification channel configuration status."""
    ntfy_base = (policy.ntfy_base_url or "").strip()
    ntfy_parsed = urlsplit(ntfy_base) if ntfy_base else None
    ntfy_host = (ntfy_parsed.hostname or "").lower() if ntfy_parsed else ""
    ntfy_port = ntfy_parsed.port if ntfy_parsed else None
    ntfy_scheme = (ntfy_parsed.scheme or "http").lower() if ntfy_parsed else ""
    ntfy_safe_display = f"{ntfy_scheme}://{ntfy_host}{f':{ntfy_port}' if ntfy_port else ''}" if ntfy_host else ""
    ntfy_is_local = ntfy_host in {"127.0.0.1", "localhost", "::1", "ntfy"}
    apprise_raw = read_secret_file(policy.apprise_urls_file, require_strict_mode=True)
    apprise_lines = [ln.strip() for ln in apprise_raw.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    apprise_schemes = sorted({ln.split("://", 1)[0].lower() for ln in apprise_lines if "://" in ln})
    webhook_raw = resolve_webhook_url(policy)
    webhook_host = (urlsplit(webhook_raw).hostname or "") if webhook_raw else ""
    return {
        "ntfy": {
            "enabled": bool(ntfy_base and policy.ntfy_topic),
            "base_url": ntfy_safe_display,
            "topic": policy.ntfy_topic,
            "local_only": ntfy_is_local,
            "mobile_reachable_hint": "仅监听本机 127.0.0.1，需配置 Telegram/飞书/Apprise 或经 Tailscale/鉴权反代方可手机接收"
            if ntfy_is_local
            else "已指向非本机地址",
        },
        "webhook": {
            "enabled": bool(webhook_raw),
            "host_masked": webhook_host or "",
        },
        "apprise": {
            "enabled": bool(apprise_lines),
            "count": len(apprise_lines),
            "schemes": apprise_schemes,
        },
        "obsidian": {
            "enabled": bool(policy.obsidian_dir),
            "dir": policy.obsidian_dir,
        },
    }


async def send_test_notification_async(
    policy: DeliveryPolicy,
    *,
    allow_localhost_webhook_ports: set[tuple[str, int]] | None = None,
    lang: str | None = None,
) -> list[dict[str, Any]]:
    """Send a real sanitized test notification through every enabled external channel and report per-channel results."""
    eff_lang = normalize_language(lang or policy.language)
    now_str = datetime.now(ZoneInfo(policy.timezone)).strftime("%Y-%m-%d %H:%M:%S %Z")
    if eff_lang == "en":
        payload = {
            "title": "[ARGUS Test Alert] Delivery Pipeline Connectivity Check",
            "body": f"This is a live test notification from ARGUS Global Intelligence ({now_str}). Receiving this confirms P0 alerts and briefings can be delivered.",
            "url": "",
            "priority_tier": "P1",
        }
        ok_detail = "Test message delivered successfully"
    else:
        payload = {
            "title": "[ARGUS 测试通知] 推送链路连通性自检",
            "body": f"这是一条来自 ARGUS 全球情报系统的真实测试通知（发送时间：{now_str}）。收到即代表该渠道可正常接收 P0/简报推送。",
            "url": "",
            "priority_tier": "P1",
        }
        ok_detail = "测试消息已成功投递"
    results: list[dict[str, Any]] = []
    channels: list[str] = []
    if policy.ntfy_base_url and policy.ntfy_topic:
        channels.append("ntfy")
    if resolve_webhook_url(policy):
        channels.append("webhook")
    apprise_raw = read_secret_file(policy.apprise_urls_file, require_strict_mode=True)
    if any(ln.strip() and not ln.strip().startswith("#") for ln in apprise_raw.splitlines()):
        channels.append("apprise")

    for ch in channels:
        t0 = time.monotonic()
        try:
            if ch == "ntfy":
                await send_ntfy_message_async(policy, payload)
            elif ch == "webhook":
                await send_webhook_message_async(policy, payload, allow_localhost_ports=allow_localhost_webhook_ports)
            elif ch == "apprise":
                await send_apprise_message_async(policy, payload)
            results.append({
                "channel": ch,
                "ok": True,
                "latency_ms": int((time.monotonic() - t0) * 1000),
                "detail": ok_detail,
            })
        except Exception as exc:
            results.append({
                "channel": ch,
                "ok": False,
                "latency_ms": int((time.monotonic() - t0) * 1000),
                "detail": redact_secrets(str(exc))[:200],
            })
    return results


@dataclass(slots=True)
class DispatchStats:
    enqueued: int = 0
    sent: int = 0
    deferred_dnd: int = 0
    deferred_rate_limit: int = 0
    retried: int = 0
    dead_lettered: int = 0
    errors: list[str] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.errors is None:
            self.errors = []


class OutboxDispatcher:
    """Reliable, idempotent, lease-verified, DND- and rate-limit-aware async delivery dispatcher."""

    def __init__(
        self,
        store: Store,
        policy: DeliveryPolicy,
        *,
        allow_localhost_webhook_ports: set[tuple[str, int]] | None = None,
    ) -> None:
        self.store = store
        self.policy = policy
        self.obsidian_dir = Path(policy.obsidian_dir)
        self.allow_localhost_webhook_ports = allow_localhost_webhook_ports
        self.worker_id = f"{socket.gethostname()}-{uuid.uuid4().hex[:6]}"

    def _active_push_channels(self) -> list[str]:
        channels: list[str] = []
        if self.policy.ntfy_base_url and self.policy.ntfy_topic:
            channels.append("ntfy")
        if resolve_webhook_url(self.policy):
            channels.append("webhook")
        apprise_raw = read_secret_file(self.policy.apprise_urls_file, require_strict_mode=True)
        if any(ln.strip() and not ln.strip().startswith("#") for ln in apprise_raw.splitlines()):
            channels.append("apprise")
        return channels

    def build_item_outbox_entries(self, item: Item, *, force_push: bool = False) -> list[dict[str, Any]]:
        """Build outbox entry dicts suitable for atomic single-transaction persistence with item."""
        entries: list[dict[str, Any]] = []
        if item.score >= self.policy.p2_threshold or force_push:
            entries.append({
                "idempotency_key": hashlib.sha256(f"obsidian|{item.item_id}".encode()).hexdigest(),
                "channel": "obsidian",
                "priority_tier": item.priority_tier,
                "payload": {"item_id": item.item_id},
                "max_attempts": self.policy.max_attempts,
            })

        is_baseline = item.source_type == "webpage_watch" and (item.metadata or {}).get("change_type") != "diff"
        is_hunter_cand = item.source_type in {"hunter_github", "hunter_web"}
        allow_urgent_push = (item.priority_tier == "P0" and not is_baseline and not is_hunter_cand) or force_push

        if allow_urgent_push:
            eff_lang = normalize_language(self.policy.language)
            disp_title = resolve_item_title(item, eff_lang)
            body = render_item(item, lang=eff_lang)
            for ch in self._active_push_channels():
                entries.append({
                    "idempotency_key": hashlib.sha256(f"{ch}|p0|{item.item_id}".encode()).hexdigest(),
                    "channel": ch,
                    "priority_tier": "P0",
                    "payload": {
                        "title": f"[ARGUS P0] {disp_title}",
                        "body": body,
                        "url": item.url,
                        "priority_tier": "P0",
                        "item_id": item.item_id,
                    },
                    "max_attempts": self.policy.max_attempts,
                })
        return entries

    def enqueue_item(self, item: Item, *, force_push: bool = False) -> int:
        added = 0
        for e in self.build_item_outbox_entries(item, force_push=force_push):
            _, created = self.store.enqueue_outbox(
                idempotency_key=e["idempotency_key"],
                item_id=item.item_id,
                channel=e["channel"],
                priority_tier=e["priority_tier"],
                payload=e["payload"],
                max_attempts=e["max_attempts"],
            )
            added += int(created)
        return added

    def enqueue_digest(
        self,
        title: str,
        markdown: str,
        *,
        tier: str = "P1",
        window_key: str,
        kind: str = "",
    ) -> int:
        """Enqueue a P1 periodic digest or P2 daily/weekly/monthly brief with unique archive path."""
        effective_kind = kind or ("p1-digest" if tier == "P1" else "daily")
        added = 0
        obs_key = hashlib.sha256(f"obsidian|digest|{effective_kind}|{tier}|{window_key}".encode()).hexdigest()
        _, created = self.store.enqueue_outbox(
            idempotency_key=obs_key,
            channel="obsidian_brief",
            priority_tier=tier,
            payload={"title": title, "body": markdown, "kind": effective_kind, "window_key": window_key},
            max_attempts=self.policy.max_attempts,
        )
        added += int(created)

        for ch in self._active_push_channels():
            key = hashlib.sha256(f"{ch}|digest|{effective_kind}|{tier}|{window_key}".encode()).hexdigest()
            _, created = self.store.enqueue_outbox(
                idempotency_key=key,
                channel=ch,
                priority_tier=tier,
                payload={"title": title, "body": markdown[:3500], "url": "", "priority_tier": tier},
                max_attempts=self.policy.max_attempts,
            )
            added += int(created)
        return added

    async def flush_async(
        self, *, now_utc: datetime | None = None, limit: int = 25, custom_sender: Any = None
    ) -> DispatchStats:
        """Async outbox flush serialized across BOTH threads and OS processes via fcntl.flock."""
        tlock = _get_db_flush_lock(self.store.path)
        lock_file_path = Path(f"{self.store.path}.flush.lock")

        def _acquire_locks() -> Any:
            tlock.acquire()
            try:
                lock_file_path.parent.mkdir(parents=True, exist_ok=True)
                fh = lock_file_path.open("a+")
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
                return fh
            except BaseException:
                tlock.release()
                raise

        def _release_locks(fh: Any) -> None:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                fh.close()
            finally:
                tlock.release()

        lock_fh = await asyncio.to_thread(_acquire_locks)
        try:
            return await self._flush_locked_async(now_utc=now_utc, limit=limit, custom_sender=custom_sender)
        finally:
            await asyncio.to_thread(_release_locks, lock_fh)

    async def _flush_locked_async(
        self, *, now_utc: datetime | None = None, limit: int = 25, custom_sender: Any = None
    ) -> DispatchStats:
        """Inner locked outbox flush with lease-owner verification, DND, rate limits, and retries."""
        stats = DispatchStats()
        now = (now_utc or datetime.now(timezone.utc)).replace(microsecond=0)
        in_quiet, quiet_resume = is_in_quiet_hours(self.policy, now_utc=now)
        due = self.store.claim_due_outbox(lease_owner=self.worker_id, lease_seconds=120, limit=limit)

        hour_ago = (now - timedelta(hours=1)).isoformat()
        day_ago = (now - timedelta(days=1)).isoformat()

        for row in due:
            obx_id = row["outbox_id"]
            channel = row["channel"]
            tier = row["priority_tier"]
            payload = row["payload"]
            item_id = row["item_id"]

            if channel == "obsidian":
                try:
                    it = self.store.get_item(payload["item_id"])
                    if it:
                        export_obsidian_card(it, self.obsidian_dir, lang=self.policy.language)
                    if self.store.mark_outbox_sent(obx_id, lease_owner=self.worker_id, item_id=item_id, channel="obsidian"):
                        stats.sent += 1
                except Exception as exc:
                    st = self.store.mark_outbox_failed(
                        obx_id, lease_owner=self.worker_id, error=redact_secrets(str(exc)), base_backoff_seconds=self.policy.base_backoff_seconds
                    )
                    stats.dead_lettered += int(st == "dead_letter")
                    stats.retried += int(st == "retry_wait")
                    stats.errors.append(f"obsidian: {redact_secrets(str(exc))}")
                continue

            if channel == "obsidian_brief":
                try:
                    export_obsidian_brief(
                        payload["body"],
                        self.obsidian_dir,
                        kind=payload.get("kind", "daily"),
                        window_key=payload.get("window_key", ""),
                    )
                    if self.store.mark_outbox_sent(obx_id, lease_owner=self.worker_id, channel="obsidian_brief"):
                        stats.sent += 1
                except Exception as exc:
                    st = self.store.mark_outbox_failed(
                        obx_id, lease_owner=self.worker_id, error=redact_secrets(str(exc)), base_backoff_seconds=self.policy.base_backoff_seconds
                    )
                    stats.dead_lettered += int(st == "dead_letter")
                    stats.retried += int(st == "retry_wait")
                    stats.errors.append(f"obsidian_brief: {redact_secrets(str(exc))}")
                continue

            if in_quiet and not (tier == "P0" and self.policy.p0_bypass_quiet_hours):
                self.store.mark_outbox_deferred(
                    obx_id,
                    lease_owner=self.worker_id,
                    status="suppressed_dnd",
                    next_attempt_at=quiet_resume.replace(microsecond=0).isoformat(),
                    reason=f"Quiet hours ({self.policy.quiet_hours_start}-{self.policy.quiet_hours_end} {self.policy.timezone})",
                )
                stats.deferred_dnd += 1
                continue

            sent_hr = self.store.count_sent_pushes_since(hour_ago)
            sent_day = self.store.count_sent_pushes_since(day_ago)
            if sent_hr >= self.policy.max_pushes_per_hour or sent_day >= self.policy.max_pushes_per_day:
                defer_to = (now + timedelta(minutes=15)).isoformat()
                self.store.mark_outbox_deferred(
                    obx_id,
                    lease_owner=self.worker_id,
                    status="suppressed_rate_limit",
                    next_attempt_at=defer_to,
                    reason=f"Rate limit hit (hour={sent_hr}/{self.policy.max_pushes_per_hour}, day={sent_day}/{self.policy.max_pushes_per_day})",
                )
                stats.deferred_rate_limit += 1
                continue

            # Verify & renew lease immediately before executing external network side-effect
            if not self.store.renew_outbox_lease(obx_id, self.worker_id, lease_seconds=120):
                stats.errors.append(f"{channel}: lease lost before dispatch for {obx_id}")
                continue

            try:
                if custom_sender is not None:
                    res = custom_sender(channel, payload)
                    if inspect.isawaitable(res):
                        await res
                elif channel == "ntfy":
                    await send_ntfy_message_async(self.policy, payload)
                elif channel == "webhook":
                    await send_webhook_message_async(
                        self.policy, payload, allow_localhost_ports=self.allow_localhost_webhook_ports
                    )
                elif channel == "apprise":
                    await send_apprise_message_async(self.policy, payload)
                else:
                    raise DeliveryError(f"Unsupported delivery channel: {channel}")
                if self.store.mark_outbox_sent(obx_id, lease_owner=self.worker_id, item_id=item_id, channel=channel):
                    stats.sent += 1
            except Exception as exc:
                msg = redact_secrets(str(exc))
                st = self.store.mark_outbox_failed(
                    obx_id, lease_owner=self.worker_id, error=msg, base_backoff_seconds=self.policy.base_backoff_seconds
                )
                if st == "dead_letter":
                    stats.dead_lettered += 1
                elif st == "retry_wait":
                    stats.retried += 1
                stats.errors.append(f"{channel}: {msg}")

        return stats

    def flush(self, *, now_utc: datetime | None = None, limit: int = 25, custom_sender: Any = None) -> DispatchStats:
        """Synchronous CLI wrapper around flush_async."""
        return asyncio.run(self.flush_async(now_utc=now_utc, limit=limit, custom_sender=custom_sender))
