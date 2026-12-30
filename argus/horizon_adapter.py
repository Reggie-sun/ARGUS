"""Thin adapter boundary wrapping upstream Thysrael/Horizon v2.1.0 scrapers & dedup.

Every outbound HTTP request—including Horizon's RSS, HackerNews, GitHub,
Telegram, and Reddit scrapers—passes through ARGUS's unified SafeAsyncTransport
with unconditional IP pinning, fail-closed DoH verification, per-hop redirect
validation, and streaming max_bytes enforcement.
"""

from __future__ import annotations

import asyncio
import base64
import calendar
import html
import json
import logging
import re
import time
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

import feedparser
import httpx
from bs4 import BeautifulSoup

from .config import SourceConfig
from .models import Item
from .security import (
    DEFAULT_MAX_BYTES,
    SecurityError,
    create_safe_async_client,
    read_secret_file,
    redact_secrets,
    safe_async_request,
    sanitize_stored_url,
    sanitize_untrusted_text,
)

logger = logging.getLogger(__name__)


_TRACKING_QUERY_KEYS = frozenset({
    "fbclid", "gclid", "yclid", "dclid", "msclkid", "mc_cid", "mc_eid",
    "ref", "ref_src", "ref_url", "source", "si", "spm", "spm_id_from",
    "from", "share_source", "share_medium", "feature", "t", "s", "vd_source",
})


def canonicalize_url(url: str) -> str:
    """Normalize URL for deduplication while stripping userinfo/tracking params and PRESERVING identifying queries."""
    raw = sanitize_stored_url(url)
    if not raw:
        return ""
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return raw.lower().rstrip("/")
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    path = parsed.path.rstrip("/")
    kept_params = sorted(
        (k, v)
        for k, v in parse_qsl(parsed.query, keep_blank_values=False)
        if not k.lower().startswith("utm_") and k.lower() not in _TRACKING_QUERY_KEYS
    )
    query = urlencode(kept_params, doseq=True)
    return urlunsplit((scheme, netloc, path, query, ""))


class SourceError(RuntimeError):
    """Raised when a single Radar source fails (isolated per source)."""


def _clean_html(value: str) -> str:
    value = re.sub(r"(?is)<(script|style|noscript).*?>.*?</\1>", " ", value or "")
    value = re.sub(r"(?s)<[^>]+>", " ", value)
    return html.unescape(re.sub(r"\s+", " ", value)).strip()


def _make_horizon_safe_client(timeout: float = 20.0) -> httpx.AsyncClient:
    """Build an httpx.AsyncClient backed strictly by SafeAsyncTransport (IP pinned + max_bytes)."""
    return create_safe_async_client(
        timeout=timeout,
        max_bytes=DEFAULT_MAX_BYTES,
        follow_redirects=True,
        max_redirects=5,
    )


def _format_horizon_failures(res: Any) -> list[str]:
    """Safely extract error messages from Horizon FetchResult.failures (dict[str, str])."""
    raw = getattr(res, "failures", None)
    if isinstance(raw, dict):
        return [f"{k}: {redact_secrets(str(v))[:160]}" for k, v in raw.items()]
    if isinstance(raw, (list, tuple)):
        return [redact_secrets(str(x))[:160] for x in raw]
    return []


def _convert_horizon_item(hitem: Any, config: SourceConfig) -> Item:
    comments = []
    for c in (getattr(hitem, "comments", None) or [])[:5]:
        author = getattr(c, "author", "")
        text = sanitize_untrusted_text(getattr(c, "text", ""), 400)
        if text:
            comments.append(f"{author}: {text}" if author else text)
    body = sanitize_untrusted_text(getattr(hitem, "content", "") or "", 16_000)
    if comments:
        body = f"{body}\n[Community Comments]\n" + "\n".join(f"- {c}" for c in comments)
    pub = getattr(hitem, "published_at", None)
    pub_iso = pub.astimezone(timezone.utc).replace(microsecond=0).isoformat() if isinstance(pub, datetime) else str(pub or "")
    meta = dict(getattr(hitem, "metadata", None) or {})
    meta.update({
        "source_kind": config.kind,
        "horizon_source_type": str(getattr(getattr(hitem, "source_type", None), "value", config.kind)),
        "horizon_id": str(getattr(hitem, "id", "")),
        "author": str(getattr(hitem, "author", "") or ""),
        "comment_count": len(getattr(hitem, "comments", None) or []),
    })
    return Item(
        source=config.name,
        source_type=config.kind,
        title=sanitize_untrusted_text(str(getattr(hitem, "title", "")), 500),
        url=sanitize_stored_url(str(getattr(hitem, "url", ""))),
        content=body,
        published_at=pub_iso,
        tags=list(config.tags),
        metadata=meta,
    )


async def _fetch_horizon_rss(config: SourceConfig, since: datetime, timeout: float) -> list[Item]:
    """Fetch RSS/Atom/YouTube Atom via ARGUS safe_async_request with transient retry & smart lookback."""
    if not config.url:
        raise SourceError(f"{config.name}: missing RSS URL")
    resp: httpx.Response | None = None
    last_exc: Exception | None = None
    async with create_safe_async_client(timeout=timeout) as client:
        for attempt in range(2):
            try:
                resp = await safe_async_request(
                    client,
                    "GET",
                    config.url,
                    headers={"Accept": "application/atom+xml, application/rss+xml, application/xml, text/xml, */*"},
                )
                if resp.status_code in {429, 502, 503, 504} and attempt == 0:
                    await asyncio.sleep(0.8)
                    continue
                break
            except (httpx.ConnectTimeout, httpx.ReadTimeout, httpx.RemoteProtocolError, httpx.ConnectError) as exc:
                last_exc = exc
                if attempt == 0:
                    await asyncio.sleep(0.6)
                    continue
                raise
    if resp is None:
        raise SourceError(f"{config.name}: {type(last_exc).__name__ if last_exc else 'RequestError'}")
    if resp.status_code >= 400:
        raise SourceError(f"{config.name}: HTTP {resp.status_code}")

    # Low-frequency official blogs & YouTube Atom feeds use at least a 10-day lookback window (DB dedup prevents duplicates)
    low_freq_kind = config.kind.lower() in {"youtube_atom"} or any(
        h in (config.url or "").lower()
        for h in ("openai.com/news", "huggingface.co/blog", "deepmind.google", "blog.google", "qwenlm.github.io")
    )
    eff_since = min(since, datetime.now(timezone.utc) - timedelta(days=10)) if low_freq_kind else since

    parsed = feedparser.parse(resp.content)
    items: list[Item] = []
    for entry in parsed.entries or []:
        if len(items) >= config.max_items:
            break
        title = _clean_html(str(entry.get("title", "")))
        link = sanitize_stored_url(str(entry.get("link", "") or entry.get("id", "")).strip())
        if not title and not link:
            continue

        pub_iso = ""
        pub_dt: datetime | None = None
        for tf in ("published_parsed", "updated_parsed"):
            st = entry.get(tf)
            if st:
                try:
                    pub_dt = datetime.fromtimestamp(calendar.timegm(st), timezone.utc)
                    pub_iso = pub_dt.replace(microsecond=0).isoformat()
                    break
                except Exception:
                    pass
        if not pub_iso:
            raw_date = str(entry.get("published") or entry.get("updated") or "")
            if raw_date:
                try:
                    pub_dt = parsedate_to_datetime(raw_date)
                    if pub_dt.tzinfo is None:
                        pub_dt = pub_dt.replace(tzinfo=timezone.utc)
                    else:
                        pub_dt = pub_dt.astimezone(timezone.utc)
                    pub_iso = pub_dt.replace(microsecond=0).isoformat()
                except Exception:
                    pub_iso = raw_date[:80]

        # Enforce collection time window strictly when publication timestamp is available
        if pub_dt is not None and pub_dt < eff_since:
            continue

        summary = ""
        if entry.get("content") and isinstance(entry["content"], list):
            summary = _clean_html(str(entry["content"][0].get("value", "")))
        if not summary:
            summary = _clean_html(str(entry.get("summary", "") or entry.get("description", "")))

        if config.extract_full_text and link and len(summary) < 400:
            try:
                import trafilatura
                async with create_safe_async_client(timeout=timeout, max_bytes=3 * 1024 * 1024) as ext_cli:
                    art_resp = await safe_async_request(ext_cli, "GET", link, max_bytes=3 * 1024 * 1024)
                    if art_resp.status_code == 200:
                        extracted = trafilatura.extract(art_resp.text, include_comments=False)
                        if extracted and len(extracted) > len(summary):
                            summary = extracted[:12_000]
            except Exception:
                pass

        items.append(
            Item(
                source=config.name,
                source_type=config.kind,
                title=sanitize_untrusted_text(title, 500),
                url=link,
                content=sanitize_untrusted_text(summary, 16_000),
                published_at=pub_iso,
                tags=list(config.tags),
                metadata={"source_kind": config.kind, "author": str(entry.get("author", "") or "")},
            )
        )
    return items


async def _fetch_horizon_hn(config: SourceConfig, since: datetime, timeout: float) -> tuple[list[Item], list[str]]:
    from src.models import HackerNewsConfig
    from src.scrapers.hackernews import HackerNewsScraper

    hn_cfg = HackerNewsConfig(
        enabled=True,
        fetch_top_stories=config.max_items,
        min_score=config.min_score or 30,
    )
    async with _make_horizon_safe_client(timeout=timeout) as http_client:
        scraper = HackerNewsScraper(hn_cfg, http_client)
        res = await scraper.fetch(since)
        fails = _format_horizon_failures(res)
        return [_convert_horizon_item(x, config) for x in res.items[: config.max_items]], fails


async def _fetch_github_releases_atom(repo: str, config: SourceConfig, wide_since: datetime, timeout: float) -> list[Item]:
    """Low-rate-limit official GitHub public releases.atom feed via ARGUS SafeAsyncTransport."""
    atom_url = f"https://github.com/{repo}/releases.atom"
    resp: httpx.Response | None = None
    async with create_safe_async_client(timeout=timeout) as client:
        for attempt in range(2):
            try:
                resp = await safe_async_request(
                    client,
                    "GET",
                    atom_url,
                    headers={"Accept": "application/atom+xml, application/xml, text/xml, */*"},
                )
                if resp.status_code in {429, 502, 503, 504} and attempt == 0:
                    await asyncio.sleep(0.8)
                    continue
                break
            except (httpx.ConnectTimeout, httpx.ReadTimeout, httpx.RemoteProtocolError, httpx.ConnectError):
                if attempt == 0:
                    await asyncio.sleep(0.6)
                    continue
                raise
    if resp is None or resp.status_code >= 400:
        raise SourceError(f"{repo}: releases.atom HTTP {resp.status_code if resp is not None else 'ERR'}")
    ctype = str((resp.headers or {}).get("content-type", "")).split(";", 1)[0].strip().lower()
    raw_bytes = resp.content or b""
    head_probe = raw_bytes[:512].lstrip().lower()
    allowed_xml_types = {"application/atom+xml", "application/xml", "text/xml", "application/rss+xml"}
    if ctype and ctype not in allowed_xml_types and not ctype.endswith("+xml"):
        raise SourceError(f"{repo}: releases.atom unexpected Content-Type {ctype!r}")
    if head_probe.startswith((b"<!doctype html", b"<html")):
        raise SourceError(f"{repo}: releases.atom returned HTML instead of Atom XML")
    parsed = feedparser.parse(raw_bytes)
    if getattr(parsed, "bozo", False) or not str(getattr(parsed, "version", "") or "").lower().startswith("atom"):
        raise SourceError(f"{repo}: releases.atom malformed or non-Atom XML payload")
    items: list[Item] = []
    for entry in parsed.entries or []:
        if len(items) >= config.max_items:
            break
        raw_title = _clean_html(str(entry.get("title", "")))
        link = sanitize_stored_url(str(entry.get("link", "") or entry.get("id", "")).strip())
        if not raw_title and not link:
            continue
        pub_iso = ""
        pub_dt: datetime | None = None
        for tf in ("updated_parsed", "published_parsed"):
            st = entry.get(tf)
            if st:
                try:
                    pub_dt = datetime.fromtimestamp(calendar.timegm(st), timezone.utc)
                    pub_iso = pub_dt.replace(microsecond=0).isoformat()
                    break
                except Exception:
                    pass
        if pub_dt is not None and pub_dt < wide_since:
            continue
        body_raw = ""
        if entry.get("content") and isinstance(entry["content"], list):
            body_raw = _clean_html(str(entry["content"][0].get("value", "")))
        if not body_raw:
            body_raw = _clean_html(str(entry.get("summary", "") or ""))
        tag_slug = link.rstrip("/").rsplit("/", 1)[-1] if "/releases/tag/" in link else raw_title
        title = raw_title if repo.lower() in raw_title.lower() else f"{repo} released {raw_title}"
        items.append(
            Item(
                source=config.name,
                source_type="horizon_github_release",
                title=sanitize_untrusted_text(title, 500),
                url=link,
                content=sanitize_untrusted_text(body_raw or f"GitHub release {tag_slug} for {repo}", 14_000),
                published_at=pub_iso,
                tags=list(config.tags) + ["github-release"],
                metadata={
                    "source_kind": "horizon_github_release",
                    "repo": repo,
                    "tag": tag_slug[:80],
                    "author": str(entry.get("author", "") or ""),
                    "via_atom": True,
                },
            )
        )
    return items


async def _fetch_horizon_github_release(config: SourceConfig, since: datetime, timeout: float) -> tuple[list[Item], list[str]]:
    repo = config.repo or config.url.rsplit("github.com/", 1)[-1].strip("/")
    if not re.fullmatch(r"[\w_.-]+/[\w_.-]+", repo):
        raise SourceError(f"Invalid GitHub repository: {repo}")
    wide_since = min(since, datetime.now(timezone.utc) - timedelta(days=30))
    # Primary: official public GitHub releases.atom (ZERO API 403 rate-limit ceiling!)
    try:
        atom_items = await _fetch_github_releases_atom(repo, config, wide_since, timeout)
        return atom_items, []
    except Exception as atom_exc:
        # Secondary fallback: Horizon GitHubScraper (with optional 0600 data/secrets/github.token Bearer auth)
        owner, name = repo.split("/", 1)
        from src.models import GitHubSourceConfig
        from src.scrapers.github import GitHubScraper

        gh_cfg = GitHubSourceConfig(type="repo_releases", owner=owner, repo=name, enabled=True)
        gh_tok = ""
        try:
            gh_tok = read_secret_file("data/secrets/github.token", require_strict_mode=True)
        except Exception:
            gh_tok = ""
        headers = {"Authorization": f"Bearer {gh_tok}"} if gh_tok else None
        async with create_safe_async_client(
            timeout=timeout,
            max_bytes=DEFAULT_MAX_BYTES,
            headers=headers,
            follow_redirects=True,
            max_redirects=5,
        ) as http_client:
            scraper = GitHubScraper([gh_cfg], http_client)
            res = await scraper.fetch(wide_since)
            fails = _format_horizon_failures(res)
            items = [_convert_horizon_item(x, config) for x in res.items[: config.max_items]]
            if not items and not fails:
                return [], []
            if not items and fails:
                fails.append(f"atom_primary: {redact_secrets(str(atom_exc))[:120]}")
            return items, fails


async def _fetch_horizon_telegram(config: SourceConfig, since: datetime, timeout: float) -> tuple[list[Item], list[str]]:
    channel = config.channel.lstrip("@").strip()
    if not channel:
        raise SourceError(f"{config.name}: missing Telegram public channel name")
    from src.models import TelegramChannelConfig, TelegramConfig
    from src.scrapers.telegram import TelegramScraper

    tg_cfg = TelegramConfig(
        enabled=True,
        channels=[TelegramChannelConfig(channel=channel, enabled=True, fetch_limit=config.max_items)],
    )
    async with _make_horizon_safe_client(timeout=timeout) as http_client:
        scraper = TelegramScraper(tg_cfg, http_client)
        res = await scraper.fetch(since)
        fails = _format_horizon_failures(res)
        return [_convert_horizon_item(x, config) for x in res.items[: config.max_items]], fails


async def _fetch_horizon_reddit(config: SourceConfig, since: datetime, timeout: float) -> tuple[list[Item], list[str]]:
    """Fetch subreddit posts via official Reddit OAuth API when 0600 data/secrets/reddit.oauth exists, else Horizon scraper."""
    sub = config.subreddit.strip()
    if sub.lower().startswith("r/"):
        sub = sub[2:].strip()
    if not sub:
        raise SourceError(f"{config.name}: missing subreddit")

    oauth_raw = read_secret_file("data/secrets/reddit.oauth", require_strict_mode=True)
    if oauth_raw:
        try:
            creds = json.loads(oauth_raw)
            client_id = str(creds.get("client_id") or "").strip()
            client_secret = str(creds.get("client_secret") or "").strip()
        except Exception as exc:
            raise SourceError(f"{config.name}: invalid reddit.oauth JSON ({type(exc).__name__})") from exc
        if client_id and client_secret:
            basic = base64.b64encode(f"{client_id}:{client_secret}".encode("utf-8")).decode("ascii")
            async with create_safe_async_client(timeout=timeout) as cli:
                tok_resp = await safe_async_request(
                    cli,
                    "POST",
                    "https://www.reddit.com/api/v1/access_token",
                    headers={
                        "Authorization": f"Basic {basic}",
                        "User-Agent": "ARGUS/1.0 (personal-intelligence; official-oauth)",
                        "Content-Type": "application/x-www-form-urlencoded",
                    },
                    content=b"grant_type=client_credentials",
                )
                if tok_resp.status_code >= 400:
                    raise SourceError(f"{config.name}: Reddit OAuth HTTP {tok_resp.status_code}")
                access_token = str((tok_resp.json() or {}).get("access_token") or "").strip()
                if not access_token:
                    raise SourceError(f"{config.name}: Reddit OAuth missing access_token")
                feed_resp = await safe_async_request(
                    cli,
                    "GET",
                    f"https://oauth.reddit.com/r/{sub}/hot.json?limit={min(25, max(5, config.max_items * 2))}",
                    headers={
                        "Authorization": f"Bearer {access_token}",
                        "User-Agent": "ARGUS/1.0 (personal-intelligence; official-oauth)",
                        "Accept": "application/json",
                    },
                )
                if feed_resp.status_code >= 400:
                    raise SourceError(f"{config.name}: Reddit OAuth feed HTTP {feed_resp.status_code}")
                children = ((feed_resp.json() or {}).get("data") or {}).get("children") or []
                out: list[Item] = []
                min_sc = int(config.min_score) if config.min_score is not None else 20
                for child in children:
                    if len(out) >= config.max_items:
                        break
                    d = child.get("data") if isinstance(child, dict) else {}
                    if not isinstance(d, dict) or d.get("stickied"):
                        continue
                    score = int(d.get("score") or 0)
                    if score < min_sc:
                        continue
                    created_utc = d.get("created_utc")
                    pub_dt = datetime.fromtimestamp(float(created_utc), timezone.utc) if created_utc else None
                    if pub_dt and pub_dt < since:
                        continue
                    title = str(d.get("title") or "").strip()
                    permalink = f"https://www.reddit.com{d.get('permalink', '')}" if d.get("permalink") else str(d.get("url") or "")
                    link = sanitize_stored_url(permalink)
                    if not title or not link:
                        continue
                    selftext = str(d.get("selftext") or "")
                    body = f"r/{sub} | Upvotes: {score} | Comments: {d.get('num_comments', 0)}\n{selftext}".strip()
                    out.append(
                        Item(
                            source=config.name,
                            source_type="horizon_reddit",
                            title=sanitize_untrusted_text(title, 360),
                            url=link,
                            content=sanitize_untrusted_text(body, 6000),
                            published_at=pub_dt.replace(microsecond=0).isoformat() if pub_dt else "",
                            tags=list(config.tags) + ["reddit", sub.lower()],
                            metadata={"source_kind": "horizon_reddit", "subreddit": sub, "score": score, "oauth": True},
                        )
                    )
                return out, []

    from src.models import RedditConfig, RedditSubredditConfig
    from src.scrapers.reddit import RedditScraper

    r_cfg = RedditConfig(
        enabled=True,
        subreddits=[
            RedditSubredditConfig(
                subreddit=sub,
                enabled=True,
                fetch_limit=config.max_items,
                min_score=config.min_score or 20,
            )
        ],
        fetch_comments=3,
    )
    async with _make_horizon_safe_client(timeout=timeout) as http_client:
        scraper = RedditScraper(r_cfg, http_client)
        res = await scraper.fetch(since)
        fails = _format_horizon_failures(res)
        return [_convert_horizon_item(x, config) for x in res.items[: config.max_items]], fails


async def _fetch_github_trending(config: SourceConfig, timeout: float) -> list[Item]:
    url = config.url or "https://github.com/trending?since=daily"
    async with create_safe_async_client(timeout=timeout) as client:
        resp = await safe_async_request(client, "GET", url)
        if resp.status_code >= 400:
            raise SourceError(f"{config.name}: HTTP {resp.status_code}")
    soup = BeautifulSoup(resp.text, "html.parser")
    items: list[Item] = []
    for row in soup.select("article.Box-row")[: config.max_items]:
        a = row.select_one("h2 a")
        if not a or not a.get("href"):
            continue
        repo_path = " ".join(a.get_text(" ", strip=True).split()).replace(" / ", "/")
        repo_url = sanitize_stored_url(urljoin("https://github.com", str(a["href"])))
        desc_el = row.select_one("p")
        desc = desc_el.get_text(" ", strip=True) if desc_el else ""
        lang_el = row.select_one("[itemprop='programmingLanguage']")
        lang = lang_el.get_text(strip=True) if lang_el else ""
        stars_today_el = row.select_one("span.d-inline-block.float-sm-right")
        stars_today = stars_today_el.get_text(" ", strip=True) if stars_today_el else ""
        content = f"GitHub Trending repository {repo_path}. Language: {lang or 'unknown'}. {stars_today}. {desc}".strip()
        items.append(
            Item(
                source=config.name,
                source_type="github_trending",
                title=f"GitHub Trending: {repo_path}",
                url=repo_url,
                content=sanitize_untrusted_text(content, 2000),
                published_at=datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
                tags=list(config.tags) + (["github", lang.lower()] if lang else ["github"]),
                metadata={"source_kind": "github_trending", "repo": repo_path, "language": lang, "stars_today": stars_today},
            )
        )
    return items


_TECH_AI_FILTER_RE = re.compile(
    r"(?i)(?:\b(?:ai|llm|gpt|claude|gemini|deepseek|qwen|kimi|agent|mcp|cursor|codex|sora|veo|comfyui|diffusion|"
    r"python|rust|linux|github|gpu|cuda|nvidia|openai|anthropic|google)\b|"
    r"大模型|人工智能|模型|算力|芯片|显卡|代码|编程|开源|开发|科技|算法|机器人|具身|自动化|智能体|视频生成|图像生成|架构|脑机接口)"
)


async def _fetch_bilibili_popular(config: SourceConfig, since: datetime, timeout: float) -> list[Item]:
    url = config.url or "https://api.bilibili.com/x/web-interface/ranking/v2?rid=188&type=all"
    async with create_safe_async_client(timeout=timeout) as client:
        resp = await safe_async_request(
            client,
            "GET",
            url,
            headers={"Referer": "https://www.bilibili.com/", "Accept": "application/json"},
        )
        if resp.status_code >= 400:
            raise SourceError(f"{config.name}: HTTP {resp.status_code}")
    payload = resp.json()
    entries = list((payload.get("data") or {}).get("list") or [])
    require_tech_filter = any(t.lower() in {"ai", "tech", "ai-industry", "ai-video-image"} for t in config.tags)
    # Enforce strict recency window: honor caller `since` bounded to max 7 days so ranking stays fresh
    recency_cutoff = max(since, datetime.now(timezone.utc) - timedelta(days=7))
    items: list[Item] = []
    for v in entries:
        if len(items) >= config.max_items:
            break
        bvid = str(v.get("bvid") or "")
        title = str(v.get("title") or "").strip()
        if not title:
            continue
        pubdate = v.get("pubdate")
        if not pubdate:
            continue
        try:
            pub_dt = datetime.fromtimestamp(int(pubdate), timezone.utc)
        except (TypeError, ValueError, OSError, OverflowError):
            continue
        if pub_dt < recency_cutoff:
            continue
        pub_iso = pub_dt.replace(microsecond=0).isoformat()
        desc = str(v.get("desc") or "")
        tname = str(v.get("tname") or "")
        if require_tech_filter and not _TECH_AI_FILTER_RE.search(f"{title} {tname} {desc}"):
            continue
        link = sanitize_stored_url(f"https://www.bilibili.com/video/{bvid}" if bvid else str(v.get("short_link_v2") or ""))
        owner = (v.get("owner") or {}).get("name", "")
        stat = v.get("stat") or {}
        content = f"分区: {tname} | UP主: {owner} | 播放: {stat.get('view', 0)} | 简介: {desc}"
        items.append(
            Item(
                source=config.name,
                source_type="bilibili",
                title=sanitize_untrusted_text(title, 300),
                url=link,
                content=sanitize_untrusted_text(content, 4000),
                published_at=pub_iso,
                tags=list(config.tags) + ([tname] if tname else []),
                metadata={"source_kind": "bilibili", "bvid": bvid, "owner": owner, "views": stat.get("view", 0)},
            )
        )
    return items


async def _fetch_hf_daily_papers(config: SourceConfig, timeout: float) -> list[Item]:
    """Fetch HuggingFace Daily Papers public JSON API via SafeAsyncTransport."""
    url = config.url or f"https://huggingface.co/api/daily_papers?limit={max(4, min(config.max_items, 20))}"
    async with create_safe_async_client(timeout=timeout) as client:
        resp = await safe_async_request(client, "GET", url, headers={"Accept": "application/json"})
        if resp.status_code >= 400:
            raise SourceError(f"{config.name}: HTTP {resp.status_code}")
    payload = resp.json()
    entries = list(payload if isinstance(payload, list) else [])[: config.max_items]
    items: list[Item] = []
    for entry in entries:
        paper = entry.get("paper") if isinstance(entry.get("paper"), dict) else {}
        pid = str(paper.get("id") or "").strip()
        title = str(entry.get("title") or paper.get("title") or "").strip()
        if not title:
            continue
        link = sanitize_stored_url(f"https://huggingface.co/papers/{pid}" if pid else "https://huggingface.co/papers")
        summary = str(entry.get("summary") or paper.get("summary") or "")
        upvotes = int(paper.get("upvotes") or entry.get("upvotes") or 0)
        pub_iso = str(entry.get("publishedAt") or paper.get("publishedAt") or "")[:80]
        ai_sum = str(paper.get("ai_summary") or "")
        body = f"HF Upvotes: {upvotes} | arXiv/HF ID: {pid}\n{ai_sum}\n{summary}".strip()
        items.append(
            Item(
                source=config.name,
                source_type="hf_daily_papers",
                title=sanitize_untrusted_text(title, 320),
                url=link,
                content=sanitize_untrusted_text(body, 6000),
                published_at=pub_iso,
                tags=list(config.tags) + ["papers"],
                metadata={"source_kind": "hf_daily_papers", "paper_id": pid, "score": upvotes},
            )
        )
    return items


async def fetch_source_with_diagnostics(
    config: SourceConfig, *, hours: int = 48, timeout: float = 20.0
) -> tuple[list[Item], list[str]]:
    """Fetch a single Radar source, preserving partial/total failure diagnostics."""
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    kind = config.kind.lower()
    try:
        if kind in {"horizon_rss", "rss", "atom", "feed", "youtube_atom", "x_rss", "twitter_rss"}:
            return await _fetch_horizon_rss(config, since, timeout), []
        if kind in {"horizon_hn", "hackernews", "hn"}:
            return await _fetch_horizon_hn(config, since, timeout)
        if kind in {"horizon_github_release", "github_release", "github-releases", "github"}:
            return await _fetch_horizon_github_release(config, since, timeout)
        if kind == "github_trending":
            return await _fetch_github_trending(config, timeout), []
        if kind in {"horizon_telegram", "telegram"}:
            return await _fetch_horizon_telegram(config, since, timeout)
        if kind in {"horizon_reddit", "reddit"}:
            return await _fetch_horizon_reddit(config, since, timeout)
        if kind in {"bilibili_popular", "bilibili"}:
            return await _fetch_bilibili_popular(config, since, timeout), []
        if kind in {"hf_daily_papers", "huggingface_papers"}:
            return await _fetch_hf_daily_papers(config, timeout), []
        raise SourceError(f"Unsupported source kind: {config.kind}")
    except SecurityError as exc:
        raise SourceError(f"{config.name}: blocked by security policy ({exc})") from exc
    except SourceError:
        raise
    except Exception as exc:
        raise SourceError(f"{config.name}: {type(exc).__name__}: {redact_secrets(str(exc))[:200]}") from exc


async def fetch_source_async(config: SourceConfig, *, hours: int = 48, timeout: float = 20.0) -> list[Item]:
    items, _ = await fetch_source_with_diagnostics(config, hours=hours, timeout=timeout)
    return items


async def fetch_all_sources_with_metrics_async(
    sources: list[SourceConfig], *, hours: int = 48, timeout: float = 20.0, max_concurrency: int = 4
) -> tuple[list[Item], list[str], list[dict[str, Any]]]:
    """Concurrently fetch all enabled Radar sources with per-source error isolation and health metrics."""
    sem = asyncio.Semaphore(max(1, max_concurrency))
    all_items: list[Item] = []
    errors: list[str] = []
    metrics: list[dict[str, Any]] = []

    async def _one(cfg: SourceConfig) -> None:
        if not cfg.enabled:
            return
        async with sem:
            t0 = time.monotonic()
            try:
                fetched, partial_errs = await fetch_source_with_diagnostics(cfg, hours=hours, timeout=timeout)
                latency_ms = int((time.monotonic() - t0) * 1000)
                all_items.extend(fetched)
                for pe in partial_errs:
                    errors.append(f"{cfg.name}: {pe}")
                status = (
                    "error"
                    if (partial_errs and not fetched)
                    else ("degraded" if partial_errs else ("ok" if fetched else "empty"))
                )
                metrics.append({
                    "source_name": cfg.name,
                    "source_kind": cfg.kind,
                    "status": status,
                    "fetched": len(fetched),
                    "latency_ms": latency_ms,
                    "error": "; ".join(partial_errs)[:400] if partial_errs else "",
                })
            except SourceError as exc:
                latency_ms = int((time.monotonic() - t0) * 1000)
                msg = str(exc)
                errors.append(msg)
                metrics.append({
                    "source_name": cfg.name,
                    "source_kind": cfg.kind,
                    "status": "error",
                    "fetched": 0,
                    "latency_ms": latency_ms,
                    "error": msg[:400],
                })

    await asyncio.gather(*[_one(s) for s in sources])
    return deduplicate_exact_urls(all_items), errors, metrics


async def fetch_all_sources_async(
    sources: list[SourceConfig], *, hours: int = 48, timeout: float = 20.0, max_concurrency: int = 4
) -> tuple[list[Item], list[str]]:
    items, errors, _ = await fetch_all_sources_with_metrics_async(
        sources, hours=hours, timeout=timeout, max_concurrency=max_concurrency
    )
    return items, errors


def deduplicate_exact_urls(items: list[Item]) -> list[Item]:
    """Cross-source canonical URL deduplication preserving identifying query params and richer content/source."""
    by_url: dict[str, Item] = {}
    unique: list[Item] = []
    for item in items:
        if item.source_type == "webpage_watch":
            unique.append(item)
            continue
        norm_url = canonicalize_url(item.url) if item.url else ""
        if norm_url and norm_url in by_url:
            primary = by_url[norm_url]
            also = list(primary.metadata.get("also_seen_on", []))
            if item.source not in also and item.source != primary.source:
                also.append(item.source)
                primary.metadata["also_seen_on"] = also
            if len(item.content) > len(primary.content):
                primary.content = item.content
                if item.metadata.get("comment_count"):
                    primary.metadata["comment_count"] = item.metadata["comment_count"]
                # Prefer community-enriched Horizon HN attribution over bare 8-char HN RSS
                if primary.source == "Hacker News RSS" and item.source_type == "horizon_hn":
                    if primary.source not in also:
                        also.append(primary.source)
                        primary.metadata["also_seen_on"] = also
                    primary.source = item.source
                    primary.source_type = item.source_type
            continue
        if norm_url:
            by_url[norm_url] = item
        unique.append(item)
    return unique
