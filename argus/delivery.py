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
from urllib.parse import parse_qsl, unquote, urlsplit
from zoneinfo import ZoneInfo

import httpx

from .config import _normalize_url_origin
from .i18n import normalize_language, resolve_item_summary, resolve_item_title
from .models import DeliveryPolicy, Item, utc_now
from .security import (
    USER_AGENT,
    SecurityError,
    UnsafeURLError,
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


def ntfy_origin(base_url: str) -> str:
    origin = _normalize_url_origin(base_url)
    return f"{origin[0]}://{origin[1]}:{origin[2]}" if origin else ""


def ntfy_auth_hint(policy: DeliveryPolicy) -> str:
    """Explain why the ntfy token is withheld, or return "" when it may be sent."""
    if not policy.ntfy_auth_origin or policy.ntfy_auth_origin == ntfy_origin(policy.ntfy_base_url):
        return ""
    return "ntfy 令牌属于原地址，不会发送到新地址；请在投递设置中重新填写 ntfy 令牌"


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

    auth_hint = ntfy_auth_hint(policy)
    headers = {
        "Content-Type": "application/json",
        "User-Agent": USER_AGENT,
        **({} if auth_hint else _load_ntfy_auth_header(policy.ntfy_auth_file)),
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
            raise DeliveryError(f"ntfy HTTP {resp.status_code}{f': {auth_hint}' if auth_hint else ''}")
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
# Sent by ARGUS itself through SafeAsyncTransport. Apprise resolves the host again when it sends,
# so a name that was public during validation could point to an internal address by then.
# Each scheme maps to the URL options ARGUS supports.
_APPRISE_HTTP_OPTIONS: dict[str, set[str]] = {"json": set(), "ntfy": {"token"}, "gotify": set()}


class _HideRejectedUrls(logging.Filter):
    """Apprise logs URLs it cannot load in full, including their tokens."""

    def filter(self, record: logging.LogRecord) -> bool:
        return not re.match(r"(Unsupported|Unparseable)\b.*URL", str(record.msg))


logging.getLogger("apprise").addFilter(_HideRejectedUrls())


def _apprise_http_kind(url: str) -> str:
    scheme = url.split("://", 1)[0].lower()
    return scheme if scheme in _APPRISE_HTTP_OPTIONS else (scheme[:-1] if scheme in {"jsons", "ntfys", "gotifys"} else "")


def _apprise_http_requests(url: str, title: str, body: str) -> list[tuple[str, dict[str, str], dict[str, Any]]]:
    """Translate a json/ntfy/gotify Apprise URL into (url, headers, JSON body) requests."""
    kind = _apprise_http_kind(url)
    scheme = "https" if url.split("://", 1)[0].lower() != kind else "http"
    try:
        parsed = urlsplit(f"{scheme}://{url.split('://', 1)[1]}")
        _ = parsed.port  # raises for an invalid port
    except ValueError:
        raise ValueError("Apprise 地址的主机或端口格式不正确") from None  # the original error quotes the address
    options = dict(parse_qsl(parsed.query, keep_blank_values=True))
    unsupported = sorted(set(options) - _APPRISE_HTTP_OPTIONS[kind])
    if unsupported:
        raise ValueError(f"Apprise {kind} 地址不支持参数: {', '.join(unsupported)[:80]}")
    base = f"{scheme}://{parsed.netloc}"
    parts = [unquote(p) for p in parsed.path.split("/") if p]
    if kind == "json":
        payload = {"version": "1.0", "title": title, "message": body, "attachments": [], "type": "info"}
        return [(f"{base}{parsed.path or '/'}", {}, payload)]
    if not parts:
        raise ValueError(f"Apprise {kind} 地址缺少主题或令牌")
    if kind == "gotify":
        prefix = parsed.path.rstrip("/").rsplit("/", 1)[0]
        return [(f"{base}{prefix}/message", {"X-Gotify-Key": parts[-1]}, {"title": title, "message": body, "priority": 5})]
    headers = {"Authorization": f"Bearer {options['token']}"} if options.get("token") else {}
    return [(f"{base}/", headers, {"topic": topic, "title": title, "message": body}) for topic in parts]


async def _check_host(url: str, allow_localhost_ports: set[tuple[str, int]] | None) -> str:
    """Validate the host of an http(s) URL and return the address to connect to."""
    _, host, port = validate_http_url_syntax(url, allow_localhost_ports=allow_localhost_ports)
    if (host, port) in (allow_localhost_ports or set()):
        return host
    return (await resolve_and_validate_host(host, port)).ips[0]


def _apprise_lines(lines: list[str]) -> list[tuple[int, str]]:
    """Return (line number, URL); several URLs on one line are separate entries, as Apprise would split them."""
    return [
        (number, url)
        for number, line in enumerate(lines, 1)
        if line.strip() and not line.strip().startswith("#")
        for url in re.split(r"[\s,;]+(?=[a-z0-9]+://)", line.strip(), flags=re.I)
    ]


def _apprise_error(number: int, url: str, exc: Exception) -> str:
    scheme = url.split("://", 1)[0].lower()
    label = f" {scheme}" if scheme in ALLOWED_APPRISE_SCHEMES else ""
    return f"第 {number} 行{label}: {redact_secrets(str(exc) or type(exc).__name__)[:140]}"


def _load_apprise(url: str) -> Any:
    """Load one URL into an Apprise object that never follows redirects."""
    import apprise

    # Apprise sends with its own HTTP client; a redirect would bypass the host checks.
    asset = apprise.AppriseAsset()
    if not hasattr(asset, "http_redirects"):
        raise DeliveryError("Installed Apprise cannot disable HTTP redirects; upgrade apprise")
    asset.http_redirects = False
    apobj = apprise.Apprise(asset=asset)
    if not apobj.add([url]):  # a list item is one URL; a bare string would be split into several
        raise ValueError("Apprise 地址无法识别，请检查协议名与参数格式")
    apobj[0].redirects = False  # regardless of how the URL spelled a redirect= option
    return apobj


def _parse_apprise_url(url: str) -> tuple[Any, str]:
    """Check an Apprise URL offline; return (Apprise object or None, http(s) URL of the server to validate or "")."""
    if "://" not in url:
        raise ValueError("Apprise 通道行必须为合法 scheme://... 格式")
    scheme = url.split("://", 1)[0].lower()
    if scheme not in ALLOWED_APPRISE_SCHEMES:
        raise ValueError(f"不支持或禁止的 Apprise 协议: {scheme}")
    apobj, server = None, ""
    if _apprise_http_kind(url):
        server = _apprise_http_requests(url, "", "")[0][0]
    else:
        # Ask the loaded service rather than the URL text, which Apprise may parse differently.
        apobj = _load_apprise(url)
        service = apobj[0]
        if getattr(service, "template", None):  # Apprise would fetch that URL or read that file
            raise ValueError("Apprise 地址禁止使用 template 参数")
        if scheme == "bark":
            if not service.targets:
                raise ValueError("Apprise bark 地址缺少设备 Key")
            server = service.notify_url
        elif hasattr(service, "smtp_host"):
            host = f"[{service.smtp_host}]" if ":" in service.smtp_host else service.smtp_host
            server = f"http://{host}:{service.port}"  # same host rules as HTTP
    return apobj, server


async def _check_apprise_url(url: str, allow_localhost_ports: set[tuple[str, int]] | None) -> Any:
    apobj, server = await asyncio.to_thread(_parse_apprise_url, url)
    address = await _check_host(server, allow_localhost_ports) if server else ""
    # Verified TLS proves the server's name before any login; otherwise connect to the checked address.
    if apobj and hasattr(apobj[0], "smtp_host") and (
        apobj[0].secure_mode == "insecure" or not apobj[0].verify_certificate
    ):
        apobj[0].smtp_host = address
    return apobj


async def validate_apprise_urls_async(
    urls: list[str], *, allow_localhost_ports: set[tuple[str, int]] | None = None
) -> list[str]:
    """Return the URLs of a config to save, or raise for the first line that could not be delivered to."""
    cleaned: list[str] = []
    for number, url in _apprise_lines(urls):
        try:
            await _check_apprise_url(url, allow_localhost_ports)
        except (ValueError, SecurityError) as exc:
            error = UnsafeURLError if isinstance(exc, SecurityError) else ValueError
            raise error(_apprise_error(number, url, exc)) from exc
        cleaned.append(url)
    return cleaned


async def _send_apprise_url(
    url: str,
    title: str,
    body: str,
    timeout: float,
    allow_localhost_ports: set[tuple[str, int]] | None,
    done: list[str],
) -> None:
    """Send to one URL unless `done` lists it as delivered; add it there on success."""
    key = hashlib.sha256(url.encode("utf-8")).hexdigest()[:8]
    if key in done:
        return
    try:
        apobj = await _check_apprise_url(url, allow_localhost_ports)
    except (ValueError, SecurityError) as exc:
        raise DeliveryError(f"Apprise URL rejected at send time: {exc}") from exc
    if apobj:
        if not await asyncio.to_thread(apobj.notify, title=title, body=body):
            # Apprise does not tell which recipient failed; a repeat for some is better than a lost alert.
            raise DeliveryError("Apprise notify returned False")
        done.append(key)
        return
    failed = ""
    async with create_safe_async_client(timeout=timeout, allow_localhost_ports=allow_localhost_ports) as cli:
        for index, (target, headers, payload) in enumerate(_apprise_http_requests(url, title, body)):
            if f"{key}.{index}" in done:
                continue
            resp = await safe_async_request(
                cli, "POST", target, headers=headers, json=payload, max_redirects=0, allow_localhost_ports=allow_localhost_ports
            )
            if resp.status_code >= 300:
                failed = f"HTTP {resp.status_code}"
            else:
                done.append(f"{key}.{index}")
    if failed:
        raise DeliveryError(failed)


async def send_apprise_message_async(
    policy: DeliveryPolicy,
    payload: dict[str, Any],
    *,
    allow_localhost_ports: set[tuple[str, int]] | None = None,
) -> None:
    """Send to every configured URL independently; finished ones are recorded in payload["apprise_done"]."""
    lines = _apprise_lines(read_secret_file(policy.apprise_urls_file, require_strict_mode=True).splitlines())
    if not lines:
        raise DeliveryError("No Apprise URLs configured")
    title = str(payload.get("title") or "ARGUS Intelligence")[:180]
    body = str(payload.get("body") or "")[:3800]
    done = payload.setdefault("apprise_done", [])
    results = await asyncio.gather(
        *(_send_apprise_url(url, title, body, policy.timeout_seconds, allow_localhost_ports, done) for _, url in lines),
        return_exceptions=True,
    )
    failures = [_apprise_error(n, url, exc) for (n, url), exc in zip(lines, results) if isinstance(exc, Exception)]
    if failures:
        raise DeliveryError("; ".join(failures)[:480])


NTFY_HIDDEN_MARK = "/***"


def ntfy_display_url(base_url: str | None) -> str:
    """Secret-redacted ntfy address as shown in the settings UI.

    Anything beyond scheme://host[:port] is replaced by a visible mark, so submitting the
    address without the mark is a real change and not mistaken for "unchanged".
    """
    base = (base_url or "").strip()
    if not base:
        return ""
    try:
        parsed = urlsplit(base)
        host = (parsed.hostname or "").lower()
        port = parsed.port
    except ValueError:
        return ""
    if not host:
        return ""
    hidden = parsed.path.strip("/") or parsed.query or parsed.fragment or "@" in parsed.netloc
    host = f"[{host}]" if ":" in host else host
    return (
        f"{(parsed.scheme or 'http').lower()}://{host}{f':{port}' if port else ''}"
        f"{NTFY_HIDDEN_MARK if hidden else ''}"
    )


def channel_status_summary(policy: DeliveryPolicy) -> dict[str, Any]:
    """Return strictly secret-redacted external notification channel configuration status."""
    ntfy_base = (policy.ntfy_base_url or "").strip()
    ntfy_parsed = urlsplit(ntfy_base) if ntfy_base else None
    ntfy_host = (ntfy_parsed.hostname or "").lower() if ntfy_parsed else ""
    ntfy_safe_display = ntfy_display_url(ntfy_base)
    ntfy_is_local = ntfy_host in {"127.0.0.1", "localhost", "::1", "ntfy"}
    apprise_raw = read_secret_file(policy.apprise_urls_file, require_strict_mode=True)
    apprise_lines = _apprise_lines(apprise_raw.splitlines())
    apprise_schemes = sorted({url.split("://", 1)[0].lower() for _, url in apprise_lines if "://" in url})
    apprise_errors: list[str] = []
    for number, url in apprise_lines:
        try:
            _, server = _parse_apprise_url(url)
            if server:
                validate_http_url_syntax(server)  # no DNS lookup for a status request
        except Exception as exc:
            apprise_errors.append(_apprise_error(number, url, exc))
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
            "auth_hint": ntfy_auth_hint(policy) if ntfy_base else "",
        },
        "webhook": {
            "enabled": bool(webhook_raw),
            "host_masked": webhook_host or "",
        },
        "apprise": {
            "enabled": bool(apprise_lines),
            "count": len(apprise_lines),
            "schemes": apprise_schemes,
            "errors": apprise_errors,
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
                await send_apprise_message_async(policy, payload, allow_localhost_ports=allow_localhost_webhook_ports)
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
        is_gh_commit = item.source_type == "horizon_github_commit"
        allow_urgent_push = (
            item.priority_tier == "P0" and not is_baseline and not is_hunter_cand and not is_gh_commit
        ) or force_push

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
                    await send_apprise_message_async(
                        self.policy, payload, allow_localhost_ports=self.allow_localhost_webhook_ports
                    )
                else:
                    raise DeliveryError(f"Unsupported delivery channel: {channel}")
                if self.store.mark_outbox_sent(obx_id, lease_owner=self.worker_id, item_id=item_id, channel=channel):
                    stats.sent += 1
            except Exception as exc:
                msg = redact_secrets(str(exc))
                st = self.store.mark_outbox_failed(
                    obx_id,
                    lease_owner=self.worker_id,
                    error=msg,
                    base_backoff_seconds=self.policy.base_backoff_seconds,
                    payload=payload,
                    partly_delivered=bool(payload.get("apprise_done")),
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
