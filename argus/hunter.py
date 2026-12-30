"""ARGUS Bounded Hunter: active discovery routed 100% through ARGUS SafeAsyncTransport.

Strictly enforces:
- search_budget (max_queries)
- max_depth (discovery -> source feed autodiscovery)
- max_concurrency
- stop_conditions (budget exhausted OR candidate quota met OR timeout)
- Unified SSRF-safe HTTP transport for ALL discovery queries (GitHub Search API,
  HN Algolia Search API, and depth-2 RSS/Atom autodiscovery; zero bypasses).
- Candidate source pool & deterministic quality scoring.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from urllib.parse import quote_plus, urljoin, urlsplit

from bs4 import BeautifulSoup

from .models import HunterBudget, Item, UserProfile, utc_now
from .security import SecurityError, create_safe_async_client, redact_secrets, safe_async_request, sanitize_untrusted_text
from .store import Store

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class HunterReport:
    hunt_id: str
    queries_used: int = 0
    budget_max: int = 0
    stop_reason: str = ""
    discovered_items: list[Item] = field(default_factory=list)
    candidates_added: int = 0
    errors: list[str] = field(default_factory=list)


def build_hunter_queries(profile: UserProfile, max_queries: int) -> list[tuple[str, str]]:
    """Build targeted discovery queries (kind, query_string) aligned with user profile."""
    queries: list[tuple[str, str]] = [
        ("github", "AI coding agent harness"),
        ("github", "MCP model context protocol"),
        ("hn_algolia", "coding agent harness"),
        ("hn_algolia", "OpenAI Anthropic DeepSeek pricing"),
        ("github", "open source video generation diffusion"),
        ("hn_algolia", "AI agent open source release"),
    ]
    for topic in profile.topics:
        if topic.enabled and topic.keywords:
            queries.append(("hn_algolia", " ".join(topic.keywords[:2])))
    return queries[:max_queries]


def score_candidate_source(
    *,
    url: str,
    source_kind: str,
    stars: int = 0,
    has_feed: bool = False,
    recent_activity: bool = False,
    domain_reputation_hit: bool = False,
) -> tuple[float, str]:
    """Deterministic source quality evaluator (0-10) with human-readable notes."""
    score = 4.0
    notes: list[str] = []
    if source_kind in {"github_release", "horizon_github_release"}:
        if stars >= 1000:
            score += 3.0
            notes.append(f"高关注开源项目(★{stars})")
        elif stars >= 200:
            score += 2.0
            notes.append(f"成长型开源项目(★{stars})")
        else:
            score += 0.8
            notes.append(f"新锐项目(★{stars})")
    if has_feed:
        score += 2.2
        notes.append("具备标准 RSS/Atom 订阅源")
    if recent_activity:
        score += 1.5
        notes.append("近期活跃更新")
    if domain_reputation_hit:
        score += 1.2
        notes.append("技术/官方高信噪比域名")
    if url.startswith("https://"):
        score += 0.5
    return round(min(10.0, score), 2), "；".join(notes) or "基础候选信源"


_HIGH_SIGNAL_DOMAINS = (
    "github.com",
    "openai.com",
    "anthropic.com",
    "deepmind.google",
    "blog.google",
    "huggingface.co",
    "deepseek.com",
    "simonwillison.net",
    "substack.com",
    "arxiv.org",
    "vercel.com",
    "cloudflare.com",
)


async def _discover_feed_from_page(page_url: str, timeout: float = 10.0) -> tuple[str, str]:
    """Depth-2 SSRF-safe autodiscovery of RSS/Atom link tags on a discovered website."""
    try:
        async with create_safe_async_client(timeout=timeout, max_bytes=1_500_000) as client:
            resp = await safe_async_request(client, "GET", page_url, max_bytes=1_500_000)
            if resp.status_code >= 400 or "html" not in resp.headers.get("content-type", "").lower():
                return "", ""
        soup = BeautifulSoup(resp.text[:250_000], "html.parser")
        title = soup.title.get_text(" ", strip=True)[:120] if soup.title else urlsplit(page_url).netloc
        for link in soup.find_all("link", rel=lambda r: r and "alternate" in [x.lower() for x in (r if isinstance(r, list) else [r])]):
            ltype = str(link.get("type") or "").lower()
            href = str(link.get("href") or "").strip()
            if href and any(ft in ltype for ft in ("rss", "atom", "xml")):
                return urljoin(page_url, href), title
        return "", title
    except Exception:
        return "", ""


async def _hunt_github(query: str, max_results: int, timeout: float) -> list[dict]:
    since_date = (datetime.now(timezone.utc) - timedelta(days=60)).strftime("%Y-%m-%d")
    q = quote_plus(f"{query} pushed:>{since_date}")
    url = f"https://api.github.com/search/repositories?q={q}&sort=stars&order=desc&per_page={max_results}"
    async with create_safe_async_client(timeout=timeout) as client:
        resp = await safe_async_request(
            client,
            "GET",
            url,
            headers={"Accept": "application/vnd.github+json"},
        )
        if resp.status_code >= 400:
            raise RuntimeError(f"GitHub search HTTP {resp.status_code}")
        payload = resp.json()
    return list(payload.get("items") or [])[:max_results]


async def _hunt_hn_algolia(query: str, max_results: int, timeout: float) -> list[dict]:
    """SSRF-safe search against official HN Algolia public JSON API."""
    q = quote_plus(query)
    url = f"https://hn.algolia.com/api/v1/search?query={q}&tags=story&hitsPerPage={max_results}"
    async with create_safe_async_client(timeout=timeout) as client:
        resp = await safe_async_request(client, "GET", url, headers={"Accept": "application/json"})
        if resp.status_code >= 400:
            raise RuntimeError(f"HN Algolia HTTP {resp.status_code}")
        payload = resp.json()
    hits = []
    for h in (payload.get("hits") or [])[:max_results]:
        href = str(h.get("url") or f"https://news.ycombinator.com/item?id={h.get('objectID', '')}").strip()
        if href.startswith(("http://", "https://")):
            hits.append({
                "title": str(h.get("title") or ""),
                "href": href,
                "points": int(h.get("points") or 0),
                "author": str(h.get("author") or ""),
                "created_at": str(h.get("created_at") or ""),
            })
    return hits


async def run_hunter(
    *,
    profile: UserProfile,
    budget: HunterBudget,
    store: Store,
    custom_query: str = "",
) -> HunterReport:
    """Execute a strictly budgeted, concurrency-limited, SSRF-safe Hunter discovery cycle."""
    hunt_id = "hunt-" + uuid.uuid4().hex[:12]
    started_at = utc_now()
    report = HunterReport(hunt_id=hunt_id, budget_max=budget.max_queries)

    if custom_query.strip():
        planned = [("github", custom_query.strip()), ("hn_algolia", custom_query.strip())][: budget.max_queries]
    else:
        planned = build_hunter_queries(profile, budget.max_queries)

    sem = asyncio.Semaphore(budget.max_concurrency)
    stop_reason = "budget_completed"

    async def _run_one(kind: str, q: str) -> None:
        nonlocal stop_reason
        if report.candidates_added >= budget.stop_after_candidates:
            stop_reason = "candidate_quota_reached"
            return
        async with sem:
            if report.candidates_added >= budget.stop_after_candidates:
                stop_reason = "candidate_quota_reached"
                return
            report.queries_used += 1
            try:
                if kind == "github":
                    repos = await _hunt_github(q, budget.max_results_per_query, budget.timeout_seconds)
                    for r in repos:
                        if report.candidates_added >= budget.stop_after_candidates:
                            stop_reason = "candidate_quota_reached"
                            break
                        full_name = str(r.get("full_name") or "")
                        html_url = str(r.get("html_url") or "")
                        if not full_name or not html_url:
                            continue
                        stars = int(r.get("stargazers_count") or 0)
                        desc = sanitize_untrusted_text(str(r.get("description") or ""), 800)
                        pushed = str(r.get("pushed_at") or "")
                        q_score, q_notes = score_candidate_source(
                            url=html_url,
                            source_kind="horizon_github_release",
                            stars=stars,
                            has_feed=True,
                            recent_activity=True,
                            domain_reputation_hit=True,
                        )
                        store.upsert_candidate_source(
                            name=f"GitHub: {full_name}",
                            url=html_url,
                            source_kind="horizon_github_release",
                            discovered_via=f"hunter:github:{q[:60]}",
                            quality_score=q_score,
                            quality_notes=q_notes,
                        )
                        report.candidates_added += 1
                        report.discovered_items.append(
                            Item(
                                source="ARGUS Hunter (GitHub)",
                                source_type="hunter_github",
                                title=f"[主动发现开源项目] {full_name} (★{stars})",
                                url=html_url,
                                content=f"仓库: {full_name} | Stars: {stars} | 语言: {r.get('language') or 'N/A'} | 最近更新: {pushed}\n简介: {desc}",
                                published_at=pushed or utc_now(),
                                tags=["hunter", "github-oss"],
                                metadata={"source_kind": "hunter_github", "repo": full_name, "stars": stars, "hunt_id": hunt_id},
                            )
                        )
                else:
                    rows = await _hunt_hn_algolia(q, budget.max_results_per_query, budget.timeout_seconds)
                    for row in rows:
                        if report.candidates_added >= budget.stop_after_candidates:
                            stop_reason = "candidate_quota_reached"
                            break
                        href = str(row.get("href") or "").strip()
                        title = sanitize_untrusted_text(str(row.get("title") or ""), 240)
                        host = (urlsplit(href).hostname or "").lower()
                        rep_hit = any(host == d or host.endswith("." + d) for d in _HIGH_SIGNAL_DOMAINS)

                        feed_url, page_title = "", title
                        if budget.max_depth >= 2 and href:
                            feed_url, detected_title = await _discover_feed_from_page(href, timeout=8.0)
                            if detected_title:
                                page_title = detected_title

                        if report.candidates_added >= budget.stop_after_candidates:
                            stop_reason = "candidate_quota_reached"
                            break

                        cand_url = feed_url or href
                        cand_kind = "horizon_rss" if feed_url else "webpage_watch"
                        q_score, q_notes = score_candidate_source(
                            url=cand_url,
                            source_kind=cand_kind,
                            has_feed=bool(feed_url),
                            recent_activity=True,
                            domain_reputation_hit=rep_hit,
                        )
                        store.upsert_candidate_source(
                            name=page_title or host or cand_url[:80],
                            url=cand_url,
                            source_kind=cand_kind,
                            discovered_via=f"hunter:hn_algolia:{q[:60]}",
                            quality_score=q_score,
                            quality_notes=q_notes,
                        )
                        report.candidates_added += 1
                        report.discovered_items.append(
                            Item(
                                source="ARGUS Hunter (HN Algolia)",
                                source_type="hunter_web",
                                title=f"[主动发现] {title or host}",
                                url=href,
                                content=f"检索主题: {q} | HN Points: {row.get('points', 0)} | Author: {row.get('author', '')}"
                                + (f"\n发现可订阅源: {feed_url}" if feed_url else ""),
                                published_at=row.get("created_at") or utc_now(),
                                tags=["hunter", "discovery"],
                                metadata={"source_kind": "hunter_web", "discovered_feed": feed_url, "hunt_id": hunt_id},
                            )
                        )
            except (SecurityError, Exception) as exc:
                report.errors.append(f"{kind}({q[:30]}): {type(exc).__name__}: {redact_secrets(str(exc))[:140]}")

    await asyncio.gather(*[_run_one(kind, q) for kind, q in planned])
    report.stop_reason = stop_reason
    store.record_hunter_run(
        hunt_id=hunt_id,
        started_at=started_at,
        finished_at=utc_now(),
        queries_used=report.queries_used,
        budget_max=report.budget_max,
        stop_reason=report.stop_reason,
        candidates_found=report.candidates_added,
        errors=report.errors,
    )
    return report
