"""Unified ARGUS orchestration pipeline (Radar + Webpage Diff + Intelligence + Hunter + Outbox Delivery)."""

from __future__ import annotations

import asyncio
import contextvars
import hashlib
import json
import logging
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

import feedparser

from .config import Settings, SourceConfig
from .delivery import (
    NTFY_HIDDEN_MARK,
    DispatchStats,
    OutboxDispatcher,
    channel_status_summary,
    export_obsidian_brief,
    ntfy_display_url,
    ntfy_origin,
    render_item,
    send_test_notification_async,
    validate_apprise_urls_async,
)
from .horizon_adapter import (
    fetch_all_sources_with_metrics_async,
    fetch_source_with_diagnostics,
    github_commits_atom_url,
    github_releases_atom_url,
    parse_github_repo_and_branch,
)
from .hunter import HunterReport, run_hunter
from .i18n import (
    normalize_language,
    resolve_address_title,
    resolve_item_summary,
    resolve_item_title,
    resolve_voice_for_lang,
    translate_lens_meta,
)
from .intelligence import (
    _bilingual_event_text,
    _extract_repo_slug,
    _within_event_window,
    answer_memory_question,
    apply_analysis_to_item,
    build_structured_briefing,
    compute_bilingual_event_match_score,
    explain_score_breakdown,
    find_related_items,
    find_tracked_commit_items_for_release,
    find_tracked_commits_for_release,
    generate_period_report,
    is_near_duplicate,
    pre_score_item,
    profile_summary_text,
    run_deep_research,
)
from .llm import AurelisClient, LLMError
from .models import Item, LensCriteria, UserProfile, WebpageWatchConfig, utc_now
from .voice import (
    ALLOWED_VOICES,
    ALLOWED_VOICES_META,
    VoiceEventHub,
    build_briefing_broadcast_script,
    build_items_broadcast_script,
    ensure_mobile_voice_token,
    normalize_voice_engine,
    normalize_voice_name,
    normalize_voice_rate,
    synthesize_speech_mp3_async,
)
from .security import (
    SecurityError,
    create_safe_async_client,
    harden_process,
    read_secret_file,
    redact_secrets,
    resolve_and_validate_host,
    safe_async_request,
    validate_http_url_syntax,
    write_secret_file_0600,
)
from .store import Store, dynamic_source_id, dynamic_watch_id
from .webpage_monitor import check_all_watches_async, check_webpage_watch

logger = logging.getLogger(__name__)
_LLM_USAGE_RESERVED_CTX: contextvars.ContextVar[bool] = contextvars.ContextVar("argus_llm_usage_reserved", default=False)
_LLM_BUDGET_CAP_CTX: contextvars.ContextVar[tuple[int, bool] | None] = contextvars.ContextVar("argus_llm_budget_cap", default=None)


@dataclass(slots=True)
class RunReport:
    run_id: str
    fetched: int = 0
    webpage_events: int = 0
    new_items: int = 0
    analyzed_llm: int = 0
    analyzed_fallback: int = 0
    enqueued: int = 0
    delivered: int = 0
    errors: list[str] = field(default_factory=list)
    items: list[Item] = field(default_factory=list)


class Pipeline:
    def __init__(self, settings: Settings, *, allow_localhost_webhook_ports: set[tuple[str, int]] | None = None) -> None:
        harden_process()
        self.settings = settings
        self.store = Store(settings.db_path)
        self.profile = self._ensure_profile()
        self.llm = AurelisClient(
            base_url=settings.aurelis_base_url,
            api_key=settings.aurelis_api_key,
            model=settings.aurelis_model,
            timeout=max(45.0, settings.request_timeout_seconds * 2.5),
            enabled=settings.llm_enabled,
            max_tokens=settings.llm_max_tokens,
            allow_hosts=settings.allow_test_aurelis_hosts,
            usage_callback=self._on_llm_usage,
            budget_reserver=self._reserve_llm_request_slot,
            provider=settings.delivery.llm_provider,
            agy_model=settings.delivery.agy_model,
            agy_fallback_to_aurelis=settings.delivery.agy_fallback_to_aurelis,
            agu_strategy=settings.delivery.agu_strategy,
            agu_exclude_accounts=settings.delivery.agu_exclude_accounts,
        )
        self.dispatcher = OutboxDispatcher(
            self.store,
            settings.delivery,
            allow_localhost_webhook_ports=allow_localhost_webhook_ports,
        )
        self.voice_hub = VoiceEventHub()
        self.voice_cache_dir = self.settings.db_path.parent / "voice_cache"
        self.shortcut_token_path = self.settings.db_path.parent / "secrets" / "mobile_shortcut.token"

    def _reserve_llm_request_slot(self) -> bool:
        """Record each actual LLM request unconditionally (daily call cap removed) without blocking."""
        ctx_cfg = _LLM_BUDGET_CAP_CTX.get()
        is_bf = bool(ctx_cfg[1]) if ctx_cfg is not None else False
        try:
            self.store.record_llm_usage(
                prompt_tokens=0,
                completion_tokens=0,
                total_tokens=0,
                is_backfill=is_bf,
                count_call=True,
            )
            _LLM_USAGE_RESERVED_CTX.set(True)
        except Exception as exc:
            logger.warning("Failed to pre-record LLM call count in SQLite: %s", redact_secrets(str(exc))[:200])
        return True

    def _on_llm_usage(
        self,
        _model: str,
        prompt_tokens: int,
        completion_tokens: int,
        total_tokens: int,
        _purpose: str,
    ) -> None:
        reserved = _LLM_USAGE_RESERVED_CTX.get()
        if reserved:
            _LLM_USAGE_RESERVED_CTX.set(False)
        ctx_cfg = _LLM_BUDGET_CAP_CTX.get()
        is_bf = bool(ctx_cfg[1]) if ctx_cfg is not None else False
        try:
            self.store.record_llm_usage(
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                total_tokens=total_tokens,
                is_backfill=is_bf,
                count_call=not reserved,
            )
        except Exception as exc:
            logger.warning("Failed to record LLM usage in SQLite: %s", redact_secrets(str(exc))[:200])
            if reserved:
                raise

    def _ensure_profile(self) -> UserProfile:
        saved = self.store.load_profile(self.settings.profile.profile_name)
        if saved is not None:
            return saved
        self.store.save_profile(self.settings.profile)
        return self.settings.profile

    def reload_profile(self) -> UserProfile:
        self.profile = self._ensure_profile()
        return self.profile

    def save_profile(self, profile: UserProfile) -> UserProfile:
        self.store.save_profile(profile)
        self.profile = profile
        return profile

    @staticmethod
    def _resolve_repo_stream(
        kind: str, repo: str = "", url: str = "", branch: str = ""
    ) -> tuple[tuple[str, str, str] | None, str, str, str]:
        """Resolve canonical (stream_key, normalized_repo, normalized_branch, canonical_url) for GitHub sources.

        Repository slug (`owner/repo`) is case-insensitive on GitHub, whereas Git branch names are
        case-sensitive (`Feature/X` != `feature/x`) and are preserved verbatim.
        """
        k = (kind or "").strip().lower()
        if k in {"horizon_github_commit", "github_commit", "github_commits", "github-commits"}:
            try:
                p_repo, p_branch = parse_github_repo_and_branch(repo=repo, url=url, branch=branch)
                canon_atom = github_commits_atom_url(p_repo.lower(), p_branch).rstrip("/")
                return (
                    ("horizon_github_commit", p_repo.lower(), p_branch),
                    p_repo,
                    p_branch,
                    canon_atom,
                )
            except (ValueError, SecurityError):
                return (
                    (("horizon_github_commit", repo.strip().lower(), branch.strip()) if repo.strip() else None),
                    repo.strip(),
                    branch.strip(),
                    url.strip().rstrip("/"),
                )
        if k in {"horizon_github_release", "github_release", "github-releases", "github"}:
            try:
                p_repo, _ = parse_github_repo_and_branch(repo=repo, url=url)
                return (
                    ("horizon_github_release", p_repo.lower(), ""),
                    p_repo,
                    "",
                    github_releases_atom_url(p_repo.lower()).rstrip("/"),
                )
            except (ValueError, SecurityError):
                return (
                    (("horizon_github_release", repo.strip().lower(), "") if repo.strip() else None),
                    repo.strip(),
                    "",
                    url.strip().rstrip("/").lower(),
                )
        if repo.strip() and k not in {"horizon_telegram", "telegram"}:
            return ((k, repo.strip().lower(), branch.strip()), repo.strip(), branch.strip(), url.strip().rstrip("/").lower())
        return None, repo.strip(), branch.strip(), url.strip().rstrip("/").lower()

    def active_sources(self) -> list[SourceConfig]:
        """Merge static configured Radar sources with verified dynamically promoted/manual sources."""
        merged = list(self.settings.sources)
        seen_urls: set[str] = set()
        seen_repo_streams: set[tuple[str, str, str]] = set()
        for s in merged:
            s_key, _, _, canon_url = self._resolve_repo_stream(s.kind, s.repo, s.url, s.branch)
            if s_key is not None:
                seen_repo_streams.add(s_key)
                if canon_url:
                    seen_urls.add(canon_url)
            elif s.url:
                seen_urls.add(s.url.strip().rstrip("/").lower())
        seen_channels = {s.channel.strip().lstrip("@").lower() for s in merged if s.channel}
        for ds in self.store.list_dynamic_sources(status="active"):
            kind = str(ds.get("kind") or "").lower()
            if kind == "webpage_watch":
                continue
            url = str(ds.get("url") or "").strip()
            repo = str(ds.get("repo") or "").strip()
            channel = ""
            if kind in {"horizon_telegram", "telegram"}:
                channel = repo.lstrip("@") if repo else url.rstrip("/").rsplit("/", 1)[-1].lstrip("@")
                if channel.lower() in seen_channels:
                    continue
            stream_key, norm_repo, branch, canon_url = self._resolve_repo_stream(kind, repo, url, "")
            if stream_key is not None:
                if stream_key in seen_repo_streams or (canon_url and canon_url in seen_urls):
                    continue
            elif url and url.rstrip("/").lower() in seen_urls:
                continue
            merged.append(
                SourceConfig(
                    kind=kind,
                    name=str(ds.get("name") or norm_repo or channel or url),
                    url=url,
                    repo="" if channel else norm_repo,
                    branch=branch,
                    channel=channel,
                    enabled=True,
                    max_items=6,
                    extract_full_text=kind in {"horizon_rss", "rss", "atom"},
                    tags=list(ds.get("tags") or ["hunter-promoted"]),
                )
            )
            if channel:
                seen_channels.add(channel.lower())
            elif stream_key is not None:
                seen_repo_streams.add(stream_key)
                if canon_url:
                    seen_urls.add(canon_url)
            elif url:
                seen_urls.add(url.rstrip("/").lower())
        return merged

    def active_webpage_watches(self) -> list[WebpageWatchConfig]:
        """Merge static configured webpage watches with dynamically promoted webpage watches."""
        merged = list(self.settings.webpage_watches)
        seen_urls = {w.url.strip().rstrip("/").lower() for w in merged if w.url}
        for ds in self.store.list_dynamic_sources(status="active"):
            if str(ds.get("kind") or "").lower() != "webpage_watch":
                continue
            url = str(ds.get("url") or "").strip()
            if not url or url.rstrip("/").lower() in seen_urls:
                continue
            merged.append(
                WebpageWatchConfig(
                    watch_id=dynamic_watch_id(str(ds["source_id"])),
                    name=str(ds.get("name") or url[:60]),
                    url=url,
                    category="hunter-watch",
                    tags=list(ds.get("tags") or ["hunter-promoted", "webpage"]),
                    enabled=True,
                )
            )
            seen_urls.add(url.rstrip("/").lower())
        return merged

    async def promote_candidate_async(self, candidate_id: str) -> dict[str, Any]:
        """Verify and promote a Hunter candidate into active Radar / Webpage Watch with strict SSRF checks."""
        cand = self.store.get_candidate_source(candidate_id)
        if cand is None:
            raise KeyError(candidate_id)
        if str(cand.get("status") or "").lower() == "rejected":
            raise ValueError("该候选源已被拒绝，需先恢复为 candidate 状态后才能校验并晋升")

        existing = self.store.get_dynamic_source_by_candidate(candidate_id)
        if existing and existing.get("status") == "active":
            return {
                "status": "already_active",
                "candidate_id": candidate_id,
                "source": existing,
                "verification": "该候选源已在活跃雷达中运行",
            }

        raw_kind = str(cand.get("source_kind") or "webpage_watch").strip().lower()
        url = str(cand.get("url") or "").strip()
        name = str(cand.get("name") or url[:80]).strip()
        repo = ""
        normalized_kind = raw_kind
        verification_msg = ""

        try:
            # Strict OWASP SSRF validation — ZERO localhost exceptions for promoted sources
            _, host, port = validate_http_url_syntax(url, allow_localhost_ports=None)
            await resolve_and_validate_host(host, port)

            if raw_kind in {"horizon_github_release", "github_release", "github"}:
                normalized_kind = "horizon_github_release"
                parsed = urlsplit(url)
                if (parsed.hostname or "").lower() not in {"github.com", "www.github.com"}:
                    raise SecurityError("GitHub Release 源必须位于 github.com")
                parts = [p for p in parsed.path.strip("/").split("/") if p]
                if len(parts) < 2:
                    raise SecurityError("无效的 GitHub 仓库路径")
                repo = f"{parts[0]}/{parts[1]}"
                if not re.fullmatch(r"[\w_.-]+/[\w_.-]+", repo):
                    raise SecurityError(f"非法 GitHub 仓库标识: {repo}")
                api_url = f"https://api.github.com/repos/{repo}"
                async with create_safe_async_client(timeout=min(15.0, self.settings.request_timeout_seconds)) as client:
                    resp = await safe_async_request(
                        client,
                        "GET",
                        api_url,
                        headers={"Accept": "application/vnd.github+json"},
                    )
                if resp.status_code == 200:
                    meta = resp.json()
                    stars = int(meta.get("stargazers_count") or 0)
                    verification_msg = f"已校验 GitHub 仓库 {repo}（★{stars}），已接入低限流公开 Releases Atom 采集器（发版后提醒可升级）"
                elif resp.status_code == 403:
                    # Unauthenticated GitHub API rate-limit — verify public releases.atom feed directly
                    async with create_safe_async_client(timeout=min(15.0, self.settings.request_timeout_seconds)) as client:
                        r_atom = await safe_async_request(client, "GET", f"https://github.com/{repo}/releases.atom")
                    if r_atom.status_code >= 400:
                        raise RuntimeError(f"GitHub 仓库验证失败: HTTP {r_atom.status_code}")
                    verification_msg = f"已校验公开仓库 Releases Atom 源 https://github.com/{repo}/releases.atom（发版后提醒可升级）"
                else:
                    raise RuntimeError(f"GitHub 仓库不可访问: HTTP {resp.status_code}")

            elif raw_kind in {"horizon_github_commit", "github_commit", "github_commits", "github-commits"}:
                normalized_kind = "horizon_github_commit"
                repo, branch = parse_github_repo_and_branch(url=url)
                atom_url = github_commits_atom_url(repo, branch)
                url = atom_url
                async with create_safe_async_client(timeout=min(15.0, self.settings.request_timeout_seconds)) as client:
                    r_atom = await safe_async_request(
                        client,
                        "GET",
                        atom_url,
                        headers={"Accept": "application/atom+xml, application/xml, text/xml, */*"},
                    )
                if r_atom.status_code >= 400:
                    raise RuntimeError(f"GitHub 提交记录源不可访问: HTTP {r_atom.status_code}")
                ctype = str((r_atom.headers or {}).get("content-type", "")).split(";", 1)[0].strip().lower()
                raw_bytes = r_atom.content or b""
                head_probe = raw_bytes[:512].lstrip().lower()
                if (ctype and ctype not in {"application/atom+xml", "application/xml", "text/xml", "application/rss+xml"} and not ctype.endswith("+xml")) or head_probe.startswith((b"<!doctype html", b"<html")):
                    raise RuntimeError("返回内容不是有效的 GitHub Commits Atom 订阅源")
                parsed_feed = feedparser.parse(raw_bytes)
                if getattr(parsed_feed, "bozo", False) or not str(getattr(parsed_feed, "version", "") or "").lower().startswith("atom"):
                    raise RuntimeError("GitHub Commits Atom XML 格式异常")
                entries = list(parsed_feed.entries or [])
                branch_desc = f"分支 {branch}" if branch else "默认主分支"
                verification_msg = (
                    f"已校验 GitHub 提交记录源 {repo}（{branch_desc}，{len(entries)} 条近期提交），"
                    "仅追踪修复进展「修没修」，不触发 P0 升级急推"
                )

            elif raw_kind in {"horizon_rss", "rss", "atom", "feed", "youtube_atom"}:
                normalized_kind = "horizon_rss"
                async with create_safe_async_client(timeout=min(15.0, self.settings.request_timeout_seconds)) as client:
                    resp = await safe_async_request(
                        client,
                        "GET",
                        url,
                        headers={"Accept": "application/atom+xml, application/rss+xml, application/xml, text/xml, */*"},
                    )
                if resp.status_code >= 400:
                    raise RuntimeError(f"订阅源返回 HTTP {resp.status_code}")
                parsed_feed = feedparser.parse(resp.content)
                entries = list(parsed_feed.entries or [])
                feed_title = str((parsed_feed.feed or {}).get("title") or "").strip()
                if not entries and not feed_title:
                    raise RuntimeError("返回内容不是有效的 RSS/Atom 订阅源")
                verification_msg = f"已验证 RSS/Atom 订阅源（{len(entries)} 条可见条目），已接入常规雷达采集"

            else:
                normalized_kind = "webpage_watch"
                norm_url = url.strip().rstrip("/").lower()
                existing_watch = next(
                    (w for w in self.active_webpage_watches() if w.url.strip().rstrip("/").lower() == norm_url),
                    None,
                )
                if existing_watch is not None:
                    self.store.update_candidate_status(candidate_id, "approved")
                    return {
                        "status": "already_active",
                        "candidate_id": candidate_id,
                        "watch_id": existing_watch.watch_id,
                        "verification": f"该网页链接已在监控目标 {existing_watch.watch_id} 中运行，无需重复建立基线",
                    }
                watch_id = dynamic_watch_id(dynamic_source_id(candidate_id))
                watch = WebpageWatchConfig(
                    watch_id=watch_id,
                    name=name,
                    url=url,
                    category="hunter-watch",
                    tags=["hunter-promoted", "webpage"],
                    enabled=True,
                )
                baseline_item, err = await check_webpage_watch(
                    watch,
                    self.store,
                    timeout=min(15.0, self.settings.request_timeout_seconds),
                )
                if err:
                    raise RuntimeError(err)
                verification_msg = (
                    "已通过 SSRF 校验并建立网页监控初始基线"
                    if baseline_item is not None
                    else "已通过 SSRF 校验并关联既有网页基线"
                )

            ds = self.store.upsert_dynamic_source(
                candidate_id=candidate_id,
                kind=normalized_kind,
                name=name,
                url=url,
                repo=repo,
                tags=["hunter-promoted", normalized_kind],
                status="active",
                last_error="",
                last_verified_at=utc_now(),
            )
            self.store.update_candidate_status(candidate_id, "approved")
            return {
                "status": "promoted",
                "candidate_id": candidate_id,
                "source": ds,
                "verification": verification_msg,
            }

        except Exception as exc:
            err_msg = redact_secrets(f"{type(exc).__name__}: {exc}")[:360]
            ds = self.store.upsert_dynamic_source(
                candidate_id=candidate_id,
                kind=normalized_kind,
                name=name,
                url=url,
                repo=repo,
                tags=["hunter-promoted"],
                status="failed",
                last_error=err_msg,
                last_verified_at="",
            )
            return {
                "status": "failed",
                "candidate_id": candidate_id,
                "source": ds,
                "error": err_msg,
            }

    async def _enrich_thin_content_async(self, item: Item) -> None:
        """SSRF-safe on-demand full-text fetch for thin RSS/blog items before LLM analysis."""
        if (
            len(item.content or "") >= 400
            or not item.url
            or item.source_type in {"webpage_watch", "horizon_github_release", "horizon_github_commit"}
        ):
            return
        try:
            _, host, port = validate_http_url_syntax(item.url, allow_localhost_ports=None)
            await resolve_and_validate_host(host, port)
            import trafilatura

            async with create_safe_async_client(timeout=min(12.0, self.settings.request_timeout_seconds), max_bytes=3 * 1024 * 1024) as cli:
                resp = await safe_async_request(cli, "GET", item.url, max_bytes=3 * 1024 * 1024)
            if resp.status_code == 200 and "html" in resp.headers.get("content-type", "").lower():
                extracted = trafilatura.extract(resp.text, include_comments=False)
                if extracted and len(extracted) > len(item.content or ""):
                    item.content = extracted[:14_000]
        except Exception:
            pass

    @staticmethod
    def _attach_release_tracked_commits(item: Item, recent: list[Item]) -> list[Item]:
        """Link same-repo tracked commits onto a Release item and return auxiliary commit Items for LLM cross-check."""
        if item.source_type != "horizon_github_release":
            return []
        tracked_meta = find_tracked_commits_for_release(item, recent, max_commits=8)
        if tracked_meta:
            item.metadata["tracked_commits_since_prev_release"] = tracked_meta
        return find_tracked_commit_items_for_release(item, recent, max_commits=3)

    @staticmethod
    def _merge_related_items(primary: list[Item], extra: list[Item], *, limit: int = 3) -> list[Item]:
        out: list[Item] = []
        seen: set[str] = set()
        for it in list(extra) + list(primary):
            if it.item_id not in seen:
                out.append(it)
                seen.add(it.item_id)
            if len(out) >= limit:
                break
        return out

    async def analyze_single_item_async(self, item_id: str, *, lang: str | None = None) -> Item:
        """On-demand 1-click Aurelis LLM bilingual analysis for any stored item."""
        eff_lang = normalize_language(lang or self.settings.delivery.language)
        item = self.store.get_item(item_id)
        if item is None:
            raise KeyError(item_id)
        old_cluster_id = item.cluster_id
        self.reload_profile()
        await self._enrich_thin_content_async(item)
        recent = self.store.recent_items(limit=240)
        tracked_commit_items = self._attach_release_tracked_commits(item, recent)
        pre_score, matched = pre_score_item(item, self.profile, self.store)
        item.score = pre_score
        item.tags = list(dict.fromkeys(list(item.tags) + matched))[:10]
        item.metadata.pop("evidence_sources", None)
        related = self._merge_related_items(find_related_items(item, recent), tracked_commit_items)
        prof_summary = profile_summary_text(self.profile, lang=eff_lang)
        if not self.llm.enabled:
            raise LLMError(
                "Aurelis LLM is disabled; cannot run on-demand analysis"
                if eff_lang == "en"
                else "Aurelis LLM 未启用，无法执行按需精析"
            )
        analysis = await asyncio.to_thread(
            self.llm.analyze_item,
            item,
            profile_summary=prof_summary,
            related_items=related,
            lang=eff_lang,
        )
        apply_analysis_to_item(
            item,
            analysis,
            store=self.store,
            p0_threshold=self.settings.delivery.p0_threshold,
            p1_threshold=self.settings.delivery.p1_threshold,
            lang=eff_lang,
        )
        outbox_entries = self.dispatcher.build_item_outbox_entries(item)
        added_outbox = self.store.update_item_with_outbox(
            item,
            outbox_entries,
            reconcile_clusters=[old_cluster_id, item.cluster_id],
        )
        if added_outbox > 0:
            try:
                await self.dispatcher.flush_async(limit=10)
            except Exception:
                pass
        return item

    async def add_manual_source_async(
        self,
        *,
        kind: str,
        name: str,
        target: str,
        tags: list[str] | None = None,
    ) -> dict[str, Any]:
        """Verify and register an operator-supplied Radar source or Webpage Watch with strict SSRF checks."""
        norm_kind = (kind or "").strip().lower()
        raw_target = (target or "").strip()
        clean_name = (name or "").strip()[:160]
        clean_tags = [str(t).strip()[:40] for t in (tags or []) if str(t).strip()][:8] or ["manual"]
        if not raw_target:
            raise ValueError("必须提供监控地址、GitHub 仓库或频道名")

        if norm_kind in {"horizon_github_release", "github_release", "github"}:
            norm_kind = "horizon_github_release"
            repo, _ = parse_github_repo_and_branch(repo=raw_target)
            url = f"https://github.com/{repo}"
            if not clean_name:
                clean_name = f"{repo} Releases"
        elif norm_kind in {"horizon_github_commit", "github_commit", "github_commits", "github-commits"}:
            norm_kind = "horizon_github_commit"
            repo, branch = parse_github_repo_and_branch(repo=raw_target)
            url = github_commits_atom_url(repo, branch)
            if not clean_name:
                clean_name = f"{repo} Commits" + (f" ({branch})" if branch else "")
        elif norm_kind in {"horizon_telegram", "telegram"}:
            norm_kind = "horizon_telegram"
            ch = raw_target.rstrip("/").rsplit("/", 1)[-1].lstrip("@").strip()
            if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{3,63}", ch):
                raise ValueError("无效的公开 Telegram 频道用户名")
            url = f"https://t.me/s/{ch}"
            cand_id = "manual-" + hashlib.sha256(f"tg|{ch.lower()}".encode("utf-8")).hexdigest()[:12]
            existing = self.store.get_dynamic_source_by_candidate(cand_id)
            if existing and existing.get("status") == "active":
                return {"status": "already_active", "source": existing, "verification": f"Telegram 频道 @{ch} 已在活跃雷达中"}
            _, host, port = validate_http_url_syntax(url, allow_localhost_ports=None)
            await resolve_and_validate_host(host, port)
            async with create_safe_async_client(timeout=min(15.0, self.settings.request_timeout_seconds)) as cli:
                resp = await safe_async_request(cli, "GET", url)
            if resp.status_code >= 400:
                raise RuntimeError(f"Telegram 公开频道验证失败: HTTP {resp.status_code}")
            ds = self.store.upsert_dynamic_source(
                candidate_id=cand_id,
                kind="horizon_telegram",
                name=clean_name or f"Telegram: @{ch}",
                url=url,
                repo=ch,
                tags=clean_tags,
                status="active",
                last_error="",
                last_verified_at=utc_now(),
            )
            return {"status": "promoted", "source": ds, "verification": f"已通过 SSRF 校验并激活 Telegram 频道 @{ch}"}
        elif norm_kind in {"horizon_rss", "rss", "atom", "x_rss", "twitter_rss"}:
            norm_kind = "horizon_rss"
            url = raw_target
        elif norm_kind == "webpage_watch":
            url = raw_target
        else:
            raise ValueError(f"不支持的监控源类型: {kind}")

        # Delegate RSS, GitHub Release, and Webpage Watch through the exact same SSRF-verified promotion pipeline
        cand_id = self.store.upsert_candidate_source(
            name=clean_name or url[:80],
            url=url,
            source_kind=norm_kind,
            discovered_via="manual:operator",
            quality_score=9.0,
            quality_notes="操作员手动添加监控源",
        )
        res = await self.promote_candidate_async(cand_id)
        if res.get("status") == "promoted" and clean_tags != ["manual"]:
            ds = res["source"]
            self.store.upsert_dynamic_source(
                candidate_id=cand_id,
                kind=ds["kind"],
                name=clean_name or ds["name"],
                url=ds["url"],
                repo=ds["repo"],
                tags=clean_tags,
                status="active",
                last_error="",
                last_verified_at=ds.get("last_verified_at") or utc_now(),
            )
        return res

    async def collect_async(
        self,
        *,
        console: bool = False,
        include_watches: bool = True,
        flush_outbox: bool = True,
        emit_p1_digest: bool = False,
        lang: str | None = None,
    ) -> RunReport:
        """Execute a complete Radar + Webpage Diff + Intelligence + Backfill + Outbox Delivery cycle."""
        eff_lang = normalize_language(lang or self.settings.delivery.language)
        run_id = uuid.uuid4().hex
        started = utc_now()
        report = RunReport(run_id=run_id)
        self.reload_profile()

        # 1. Horizon Radar collection across all enabled static + dynamically promoted sources with per-source health
        source_items, src_errors, src_metrics = await fetch_all_sources_with_metrics_async(
            self.active_sources(),
            hours=self.settings.collection_hours,
            timeout=self.settings.request_timeout_seconds,
        )
        report.errors.extend(src_errors)
        report.fetched += len(source_items)

        # 2. SSRF-safe Webpage / Pricing / Policy diff monitoring (static + promoted)
        watch_items: list[Item] = []
        active_watches = self.active_webpage_watches()
        watch_err_by_id: dict[str, str] = {}
        if include_watches and active_watches:
            watch_items, w_errors = await check_all_watches_async(
                active_watches,
                self.store,
                timeout=self.settings.request_timeout_seconds,
            )
            report.errors.extend(w_errors)
            for we in w_errors:
                head = we.split(":", 1)[0].strip()
                wid = head[6:].strip() if head.lower().startswith("watch ") else head
                if wid:
                    watch_err_by_id[wid] = we
            report.webpage_events = len(watch_items)
            report.fetched += len(watch_items)

        candidates = (watch_items + source_items)[: self.settings.max_items_per_run]
        recent = self.store.recent_items(limit=400)

        # 3. Exact & near-duplicate suppression + cross-round richer-content upgrade + deterministic pre-scoring
        scored_new: list[Item] = []
        upgrade_existing: list[Item] = []
        new_count_by_source: dict[str, int] = {}

        for item in candidates:
            existing_exact = self.store.get_item(item.item_id)
            if existing_exact is not None:
                continue
            dup = is_near_duplicate(item, recent)
            if dup is not None:
                changed = False
                also = list(dup.metadata.get("also_seen_on", []))
                if item.source != dup.source and item.source not in also:
                    also.append(item.source)
                    dup.metadata["also_seen_on"] = also
                    changed = True
                # Preserve richer cross-round body (e.g., Horizon HN community comments enriching 8-char RSS/legacy row)
                if len(item.content) > len(dup.content) + 80:
                    dup.content = item.content
                    if item.metadata.get("comment_count"):
                        dup.metadata["comment_count"] = item.metadata["comment_count"]
                    if dup.source == "Hacker News RSS" and item.source_type == "horizon_hn":
                        dup.source = item.source
                        dup.source_type = item.source_type
                    changed = True
                    dup_mode = str((dup.analysis or {}).get("analysis_mode") or "")
                    if dup_mode != "llm" and all(u.item_id != dup.item_id for u in upgrade_existing):
                        pre_s, matched_t = pre_score_item(dup, self.profile, self.store)
                        dup.score = max(dup.score, pre_s)
                        dup.tags = list(dict.fromkeys(list(dup.tags) + matched_t))[:10]
                        upgrade_existing.append(dup)
                if changed:
                    self.store.update_item(dup)
                continue

            self._attach_release_tracked_commits(item, recent)
            pre_score, matched_topics = pre_score_item(item, self.profile, self.store)
            item.score = pre_score
            item.tags = list(dict.fromkeys(list(item.tags) + matched_topics))[:10]
            scored_new.append(item)
            recent.append(item)

        # Prioritize highest-value items for Stage-1 LLM structured analysis
        scored_new.sort(key=lambda x: -x.score)
        prof_summary = profile_summary_text(self.profile, lang=eff_lang)
        llm_budget = int(self.settings.llm_max_items_per_run)
        unlimited_llm = llm_budget <= 0
        llm_used = 0

        for item in scored_new:
            is_baseline = item.source_type == "webpage_watch" and item.metadata.get("change_type") != "diff"
            use_llm = (
                self.llm.enabled
                and not is_baseline
                and (unlimited_llm or (llm_used < llm_budget and item.score >= self.settings.delivery.p2_threshold))
            )
            if use_llm:
                tracked_commit_items = self._attach_release_tracked_commits(item, recent)
                related = self._merge_related_items(find_related_items(item, recent), tracked_commit_items)
                cap_tok = _LLM_BUDGET_CAP_CTX.set((0, False))
                res_tok = _LLM_USAGE_RESERVED_CTX.set(False)
                try:
                    ctx_copy = contextvars.copy_context()
                    analysis = await asyncio.to_thread(
                        ctx_copy.run,
                        self.llm.analyze_item,
                        item,
                        profile_summary=prof_summary,
                        related_items=related,
                        lang=eff_lang,
                    )
                    report.analyzed_llm += 1
                    llm_used += 1
                except LLMError as exc:
                    report.errors.append(f"llm({item.item_id[:8]}): {redact_secrets(str(exc))}")
                    analysis = self.llm.fallback_analysis(item, reason=f"LLM: {exc.category}", lang=eff_lang)
                    report.analyzed_fallback += 1
                finally:
                    _LLM_USAGE_RESERVED_CTX.reset(res_tok)
                    _LLM_BUDGET_CAP_CTX.reset(cap_tok)
            else:
                if eff_lang == "en":
                    reason = (
                        "Webpage baseline snapshot"
                        if is_baseline
                        else ("Below analysis threshold or run LLM budget reached" if self.llm.enabled else "LLM disabled")
                    )
                else:
                    reason = (
                        "网页初始基线快照"
                        if is_baseline
                        else ("低于深度分析阈值或超出单轮 LLM 配额" if self.llm.enabled else "LLM 已关闭")
                    )
                analysis = self.llm.fallback_analysis(item, reason=reason, lang=eff_lang)
                report.analyzed_fallback += 1

            apply_analysis_to_item(
                item,
                analysis,
                store=self.store,
                p0_threshold=self.settings.delivery.p0_threshold,
                p1_threshold=self.settings.delivery.p1_threshold,
                lang=eff_lang,
            )
            outbox_entries = self.dispatcher.build_item_outbox_entries(item)
            is_new, added_outbox = self.store.upsert_item_with_outbox(item, outbox_entries)
            if is_new:
                report.new_items += 1
                report.items.append(item)
                report.enqueued += added_outbox
                new_count_by_source[item.source] = new_count_by_source.get(item.source, 0) + 1
                if console and item.score >= self.settings.delivery.p2_threshold:
                    print(render_item(item, lang=eff_lang), flush=True)
                    print("-" * 60, flush=True)

        # 4. Automatic LLM Backfill Queue: upgrade enriched cross-round duplicates and fallback signals
        #    so important official blog posts and backlog items never stay stuck in fallback.
        if self.llm.enabled and (unlimited_llm or llm_used < llm_budget):
            spare = 20 if unlimited_llm else min(llm_budget - llm_used, 3)
            bf_min_score = 0.0 if unlimited_llm else self.settings.delivery.p2_threshold
            backfill_pool = list(upgrade_existing)
            if len(backfill_pool) < spare:
                seen_bf = {x.item_id for x in backfill_pool}
                for cand in self.store.list_fallback_backfill_candidates(
                    limit=spare - len(backfill_pool),
                    min_score=bf_min_score,
                ):
                    if cand.item_id not in seen_bf:
                        backfill_pool.append(cand)
                        seen_bf.add(cand.item_id)
            for bf_item in backfill_pool[:spare]:
                old_bf_cid = bf_item.cluster_id
                await self._enrich_thin_content_async(bf_item)
                bf_tracked = self._attach_release_tracked_commits(bf_item, recent)
                related = self._merge_related_items(find_related_items(bf_item, recent), bf_tracked)
                cap_tok = _LLM_BUDGET_CAP_CTX.set((0, True))
                res_tok = _LLM_USAGE_RESERVED_CTX.set(False)
                try:
                    ctx_copy = contextvars.copy_context()
                    bf_analysis = await asyncio.to_thread(
                        ctx_copy.run,
                        self.llm.analyze_item,
                        bf_item,
                        profile_summary=prof_summary,
                        related_items=related,
                        lang=eff_lang,
                    )
                    apply_analysis_to_item(
                        bf_item,
                        bf_analysis,
                        store=self.store,
                        p0_threshold=self.settings.delivery.p0_threshold,
                        p1_threshold=self.settings.delivery.p1_threshold,
                        lang=eff_lang,
                    )
                    bf_outbox = self.dispatcher.build_item_outbox_entries(bf_item)
                    bf_added = self.store.update_item_with_outbox(
                        bf_item,
                        bf_outbox,
                        reconcile_clusters=[old_bf_cid, bf_item.cluster_id],
                    )
                    report.enqueued += bf_added
                    report.analyzed_llm += 1
                    llm_used += 1
                except LLMError as exc:
                    report.errors.append(f"backfill({bf_item.item_id[:8]}): {redact_secrets(str(exc))}")
                finally:
                    _LLM_USAGE_RESERVED_CTX.reset(res_tok)
                    _LLM_BUDGET_CAP_CTX.reset(cap_tok)

        # 5. Persist per-source health ledger (with latency_ms, success rate, degraded status, and disabled reasons)
        for sm in src_metrics:
            self.store.record_source_health(
                sm["source_name"],
                sm["source_kind"],
                status=sm["status"],
                fetched=sm["fetched"],
                new_items=new_count_by_source.get(sm["source_name"], 0),
                error=sm["error"],
                latency_ms=int(sm.get("latency_ms") or 0),
            )
        for w in active_watches:
            if not w.enabled:
                continue
            w_err = watch_err_by_id.get(w.watch_id, "")
            self.store.record_source_health(
                f"WebWatch: {w.name}",
                "webpage_watch",
                status="error" if w_err else "ok",
                fetched=0 if w_err else 1,
                new_items=new_count_by_source.get(f"WebWatch: {w.name}", 0),
                error=w_err,
            )

        # Auto-pause failing dynamically promoted sources after >= 6 consecutive failures (circuit breaker)
        health_by_name = {sh["source_name"]: sh for sh in self.store.list_source_health()}
        for ds in self.store.list_dynamic_sources(status="active"):
            sh = health_by_name.get(str(ds.get("name") or ""))
            if sh and int(sh.get("consecutive_failures") or 0) >= 6:
                self.store.set_dynamic_source_status(
                    str(ds["source_id"]),
                    "paused",
                    f"自动熔断暂停：连续抓取失败 {sh['consecutive_failures']} 次 ({str(sh.get('last_error') or '')[:120]})",
                )

        # Optional P1 periodic aggregation digest (regular signals & real diffs only)
        if emit_p1_digest:
            p1_items = [
                it
                for it in report.items
                if it.priority_tier in {"P0", "P1"}
                and it.source_type not in {"hunter_github", "hunter_web"}
                and not (it.source_type == "webpage_watch" and it.metadata.get("change_type") != "diff")
            ]
            if p1_items:
                window_key = datetime.now(timezone.utc).strftime("%Y-%m-%d-%H%M")
                if eff_lang == "en":
                    digest_lines = [f"# ARGUS P1 Priority Intelligence Digest ({window_key} UTC)\n"]
                    for it in p1_items[:10]:
                        d_title = resolve_item_title(it, eff_lang)
                        d_sum = resolve_item_summary(it, eff_lang, max_len=240)
                        digest_lines.append(f"## [{it.priority_tier} | {it.score:.1f}] {d_title}\n- Source: {it.source}\n- Link: {it.url}\n- Summary: {d_sum}\n")
                    digest_title = f"[ARGUS P1] Priority Intelligence Digest ({len(p1_items)} items)"
                else:
                    digest_lines = [f"# ARGUS P1 重要情报定时聚合 ({window_key} UTC)\n"]
                    for it in p1_items[:10]:
                        zh_title = (it.analysis or {}).get("chinese_title") or it.title
                        summary_zh = (it.analysis or {}).get("summary_zh") or it.summary[:240]
                        digest_lines.append(f"## [{it.priority_tier} | {it.score:.1f}] {zh_title}\n- 来源: {it.source}\n- 链接: {it.url}\n- 摘要: {summary_zh}\n")
                    digest_title = f"[ARGUS P1] 重要情报聚合 ({len(p1_items)} 条)"
                report.enqueued += self.dispatcher.enqueue_digest(
                    title=digest_title,
                    markdown="\n".join(digest_lines),
                    tier="P1",
                    window_key=window_key,
                    kind="p1-digest",
                )

        if flush_outbox:
            dstats: DispatchStats = await self.dispatcher.flush_async()
            report.delivered += dstats.sent
            report.errors.extend(dstats.errors)

        # Auto-voice broadcast hook for newly collected signals matching active voice lens (or min tier)
        if report.items and self.settings.delivery.voice_enabled and self.settings.delivery.voice_auto_on_collect:
            try:
                await self._maybe_auto_broadcast_new_items_async(report.items, lang=eff_lang)
            except Exception as exc:
                logger.warning("Auto voice broadcast failed gracefully: %s", redact_secrets(str(exc)))

        self.store.record_run(
            run_id,
            started,
            utc_now(),
            report.fetched,
            report.new_items,
            report.delivered,
            report.errors,
        )
        return report

    def collect(
        self,
        *,
        console: bool = False,
        include_watches: bool = True,
        flush_outbox: bool = True,
        emit_p1_digest: bool = False,
        lang: str | None = None,
    ) -> RunReport:
        return asyncio.run(
            self.collect_async(
                console=console,
                include_watches=include_watches,
                flush_outbox=flush_outbox,
                emit_p1_digest=emit_p1_digest,
                lang=lang,
            )
        )

    async def hunt_async(self, custom_query: str = "", *, lang: str | None = None) -> HunterReport:
        eff_lang = normalize_language(lang or self.settings.delivery.language)
        self.reload_profile()
        hrep = await run_hunter(
            profile=self.profile,
            budget=self.settings.hunter,
            store=self.store,
            custom_query=custom_query,
        )
        prof_summary = profile_summary_text(self.profile, lang=eff_lang)
        unlimited_llm = int(self.settings.llm_max_items_per_run) <= 0
        for idx, item in enumerate(hrep.discovered_items):
            if self.store.get_item(item.item_id) is not None:
                continue
            pre_score, matched = pre_score_item(item, self.profile, self.store)
            item.score = pre_score
            item.tags = list(dict.fromkeys(list(item.tags) + matched))[:10]
            if self.llm.enabled and (unlimited_llm or (idx < 3 and pre_score >= self.settings.delivery.p2_threshold)):
                try:
                    analysis = await asyncio.to_thread(
                        self.llm.analyze_item,
                        item,
                        profile_summary=prof_summary,
                        lang=eff_lang,
                    )
                except LLMError as exc:
                    analysis = self.llm.fallback_analysis(item, reason=f"LLM: {exc.category}", lang=eff_lang)
            else:
                analysis = self.llm.fallback_analysis(
                    item,
                    reason="Hunter discovery lead" if eff_lang == "en" else "Hunter 候选发现",
                    lang=eff_lang,
                )
            apply_analysis_to_item(
                item,
                analysis,
                store=self.store,
                p0_threshold=self.settings.delivery.p0_threshold,
                p1_threshold=self.settings.delivery.p1_threshold,
                lang=eff_lang,
            )
            outbox_entries = self.dispatcher.build_item_outbox_entries(item)
            self.store.upsert_item_with_outbox(item, outbox_entries)
        await self.dispatcher.flush_async()
        return hrep

    def hunt(self, custom_query: str = "", *, lang: str | None = None) -> HunterReport:
        return asyncio.run(self.hunt_async(custom_query=custom_query, lang=lang))

    def brief(self, limit: int = 20, minimum_score: float = 0.0, tier: str | None = None) -> list[Item]:
        return self.store.recent_items(limit=limit, minimum_score=minimum_score, tier=tier)

    def ask(
        self,
        question: str,
        history: list[dict[str, str]] | None = None,
        *,
        lang: str | None = None,
    ) -> dict[str, Any]:
        eff_lang = normalize_language(lang or self.settings.delivery.language)
        return answer_memory_question(question, store=self.store, llm=self.llm, history=history, lang=eff_lang)

    async def deep_research_async(
        self,
        topic: str = "",
        item_id: str = "",
        *,
        lang: str | None = None,
    ) -> dict[str, Any]:
        eff_lang = normalize_language(lang or self.settings.delivery.language)
        return await run_deep_research(topic, store=self.store, llm=self.llm, item_id=item_id, lang=eff_lang)

    def deep_research(self, topic: str = "", item_id: str = "", *, lang: str | None = None) -> dict[str, Any]:
        return asyncio.run(self.deep_research_async(topic=topic, item_id=item_id, lang=lang))

    async def generate_and_save_briefing_async(
        self,
        *,
        kind: str = "daily",
        days: int | None = None,
        window_key: str = "",
        enqueue_delivery: bool = False,
        lang: str | None = None,
    ) -> dict[str, Any]:
        """Generate structured 5-minute Core Briefing, archive to SQLite + Obsidian, and record accurate delivery results."""
        eff_lang = normalize_language(lang or self.settings.delivery.language)
        norm_kind = kind if kind in {"daily", "weekly", "monthly"} else "daily"
        eff_days = days if days is not None else (1 if norm_kind == "daily" else (7 if norm_kind == "weekly" else 30))
        tz = ZoneInfo(self.settings.delivery.timezone)
        now_local = datetime.now(tz)
        lang_suffix = "-en" if eff_lang == "en" else ""
        if window_key:
            eff_window = f"{window_key}-en" if (eff_lang == "en" and not window_key.endswith("-en")) else window_key
        else:
            eff_window = (
                f"daily-{now_local.strftime('%Y-%m-%d-%H')}{lang_suffix}"
                if norm_kind == "daily"
                else (
                    f"weekly-{now_local.strftime('%Y-W%W')}{lang_suffix}"
                    if norm_kind == "weekly"
                    else f"monthly-{now_local.strftime('%Y-%m')}{lang_suffix}"
                )
            )
        built = await asyncio.to_thread(
            build_structured_briefing,
            self.store,
            self.llm,
            kind=norm_kind,
            days=eff_days,
            window_key=eff_window,
            timezone_name=self.settings.delivery.timezone,
            lang=eff_lang,
            profile=self.reload_profile(),
        )
        delivered_channels: list[str] = []
        try:
            export_obsidian_brief(built["markdown"], self.settings.obsidian_dir, kind=norm_kind, window_key=eff_window)
            delivered_channels.append("obsidian")
        except Exception as exc:
            logger.warning("Failed to export briefing markdown to Obsidian: %s", type(exc).__name__)
        if enqueue_delivery:
            tier = "P1" if norm_kind == "daily" else "P2"
            target_channels = self.dispatcher._active_push_channels()
            self.dispatcher.enqueue_digest(
                title=built["title"],
                markdown=built["markdown"],
                tier=tier,
                window_key=eff_window,
                kind=norm_kind,
            )
            await self.dispatcher.flush_async(limit=10)
            # Check exact per-channel outbox status for THIS briefing's idempotency keys
            with self.store.connection() as db:
                for ch in target_channels:
                    ikey = hashlib.sha256(f"{ch}|digest|{norm_kind}|{tier}|{eff_window}".encode()).hexdigest()
                    row = db.execute("SELECT status FROM delivery_outbox WHERE idempotency_key=?", (ikey,)).fetchone()
                    if row and str(row["status"]) == "sent":
                        delivered_channels.append(ch)
        saved_brief = self.store.save_briefing(
            kind=norm_kind,
            window_key=eff_window,
            title=built["title"],
            markdown=built["markdown"],
            sections=built["sections"],
            item_ids=built["item_ids"],
            delivered_channels=sorted(set(delivered_channels)),
            language=eff_lang,
            overall_synthesis=built.get("overall_synthesis") or {},
        )
        if enqueue_delivery and self.settings.delivery.voice_enabled and saved_brief.get("item_ids"):
            try:
                await self.broadcast_voice_for_brief_async(saved_brief, lang=eff_lang)
            except Exception as exc:
                logger.warning("Scheduled brief voice broadcast skipped: %s", redact_secrets(str(exc)))
        return saved_brief

    async def _maybe_auto_broadcast_new_items_async(
        self,
        new_items: list[Item],
        *,
        lang: str | None = None,
    ) -> dict[str, Any] | None:
        """Select newly collected items matching user's voice-auto lenses (or min tier) and push to Voice Hub."""
        from .analytics import classify_item_dimensions, matches_lens_criteria

        eff_lang = normalize_language(lang or self.settings.delivery.language)
        voice_lenses = self.store.list_voice_auto_lenses()
        matched: list[Item] = []
        matched_lens_id = ""
        tier_order = {"P0": 3, "P1": 2, "P2": 1}
        min_rank = tier_order.get((self.settings.delivery.voice_min_tier or "P1").upper(), 2)

        for it in new_items:
            dims = classify_item_dimensions(it, [])
            if dims["item_kind"] not in {"signal", "diff"}:
                continue
            if voice_lenses:
                for ln in voice_lenses:
                    if matches_lens_criteria(it, dims, ln.get("criteria") or {}):
                        matched.append(it)
                        if not matched_lens_id:
                            matched_lens_id = str(ln["lens_id"])
                        break
            else:
                if it.source_type == "horizon_github_commit":
                    continue
                if tier_order.get(dims["priority_tier"], 0) >= min_rank:
                    matched.append(it)

        if not matched:
            return None
        matched.sort(key=lambda x: (-float(x.score or 0.0), x.collected_at))
        return await self.broadcast_voice_for_items_async(
            matched[:5],
            kind="auto_alert",
            lens_id=matched_lens_id,
            lang=eff_lang,
        )

    async def broadcast_voice_for_items_async(
        self,
        items: list[Item],
        *,
        kind: str = "alert",
        title: str = "",
        lens_id: str = "",
        max_items: int = 5,
        lang: str | None = None,
    ) -> dict[str, Any]:
        """Generate spoken bilingual script + optional MP3, store in SQLite, and broadcast over live SSE."""
        pol = self.settings.delivery
        eff_lang = normalize_language(lang or pol.language)
        eff_voice = resolve_voice_for_lang(pol.voice_name, eff_lang)
        b_title, script, est_sec = build_items_broadcast_script(
            items,
            address_title=pol.voice_address_title,
            heading=title,
            max_items=max_items,
            lang=eff_lang,
        )
        fname, ready, tts_err = await synthesize_speech_mp3_async(
            script,
            cache_dir=self.voice_cache_dir,
            voice=eff_voice,
            rate=pol.voice_rate,
            engine=pol.voice_engine,
        )
        top_tier = "P0" if any(it.priority_tier == "P0" for it in items) else ("P1" if any(it.priority_tier == "P1" for it in items) else "P2")
        rec = self.store.save_voice_broadcast(
            kind=kind,
            title=b_title,
            script_text=script,
            audio_filename=fname,
            audio_ready=ready,
            voice_name=normalize_voice_name(eff_voice),
            voice_rate=normalize_voice_rate(pol.voice_rate),
            priority_tier=top_tier,
            lens_id=lens_id,
            item_ids=[it.item_id for it in items[:max_items]],
            duration_est_sec=est_sec,
            language=eff_lang,
        )
        if tts_err and not ready:
            rec["fallback_reason"] = tts_err
        self.voice_hub.publish({"type": "broadcast", "broadcast": rec})
        return rec

    async def broadcast_voice_for_brief_async(
        self,
        brief: dict[str, Any],
        *,
        lang: str | None = None,
    ) -> dict[str, Any]:
        pol = self.settings.delivery
        # Always keep spoken voice language aligned with archived briefing's stored content language
        stored_brief_lang = normalize_language(brief.get("language")) if brief.get("language") else None
        eff_lang = stored_brief_lang or normalize_language(lang or pol.language)
        eff_voice = resolve_voice_for_lang(pol.voice_name, eff_lang)
        b_title, script, est_sec = build_briefing_broadcast_script(
            brief,
            address_title=pol.voice_address_title,
            lang=eff_lang,
        )
        fname, ready, tts_err = await synthesize_speech_mp3_async(
            script,
            cache_dir=self.voice_cache_dir,
            voice=eff_voice,
            rate=pol.voice_rate,
            engine=pol.voice_engine,
        )
        rec = self.store.save_voice_broadcast(
            kind="briefing",
            title=b_title,
            script_text=script,
            audio_filename=fname,
            audio_ready=ready,
            voice_name=normalize_voice_name(eff_voice),
            voice_rate=normalize_voice_rate(pol.voice_rate),
            priority_tier="P1",
            item_ids=list(brief.get("item_ids") or [])[:8],
            duration_est_sec=est_sec,
            language=eff_lang,
        )
        if tts_err and not ready:
            rec["fallback_reason"] = tts_err
        self.voice_hub.publish({"type": "broadcast", "broadcast": rec})
        return rec

    async def broadcast_voice_for_lens_async(
        self,
        *,
        lens_id: str = "",
        criteria: LensCriteria | dict[str, Any] | None = None,
        max_items: int = 5,
        lang: str | None = None,
    ) -> dict[str, Any]:
        from .analytics import classify_item_dimensions, matches_lens_criteria

        eff_lang = normalize_language(lang or self.settings.delivery.language)
        eff_crit: dict[str, Any] | LensCriteria | None = criteria
        heading = ""
        if lens_id and eff_crit is None:
            ln = self.store.get_lens(lens_id)
            if ln is None:
                raise ValueError("Custom lens not found" if eff_lang == "en" else "未找到指定自定义镜头")
            eff_crit = ln.get("criteria") or {}
            ln_name, _ = translate_lens_meta(lens_id, str(ln["name"]), str(ln.get("description") or ""), eff_lang)
            heading = f"ARGUS Lens Broadcast · {ln_name}" if eff_lang == "en" else f"ARGUS 镜头播报 · {ln_name}"
        read_ids = self.store.read_item_ids()
        delivery_map = self.store.item_delivery_map()
        matched: list[Item] = []
        for it in self.store.all_items():
            dims = classify_item_dimensions(it, delivery_map.get(it.item_id, []))
            if matches_lens_criteria(it, dims, eff_crit, read_ids=read_ids):
                matched.append(it)
        tier_rank = {"P0": 0, "P1": 1, "P2": 2}
        matched.sort(key=lambda x: (tier_rank.get(x.priority_tier, 3), -float(x.score or 0.0), x.collected_at))
        return await self.broadcast_voice_for_items_async(
            matched[:max_items],
            kind="lens",
            title=heading,
            lens_id=lens_id,
            max_items=max_items,
            lang=eff_lang,
        )

    async def run_llm_backfill_async(
        self,
        *,
        batch_size: int = 20,
        daily_call_cap: int = 0,
        lang: str | None = None,
    ) -> dict[str, Any]:
        """Drain persistent fallback backlog with priority ordering and failure backoff (daily call cap removed)."""
        del daily_call_cap  # Deprecated compatibility argument; daily call cap protection has been removed.
        eff_lang = normalize_language(lang or self.settings.delivery.language)
        self.reload_profile()
        unlimited_llm = int(self.settings.llm_max_items_per_run) <= 0
        min_score = 0.0 if unlimited_llm else self.settings.delivery.p2_threshold
        usage_before = self.store.get_llm_usage_today()
        if not self.llm.enabled:
            return {
                "upgraded": 0,
                "failed": 0,
                "cap_reached": False,
                "remaining_backlog": self.store.count_fallback_backlog(min_score=min_score),
                "usage": usage_before,
                "note": "LLM disabled" if eff_lang == "en" else "LLM 未启用",
            }

        eff_batch = min(max(1, int(batch_size)), 200 if unlimited_llm else 25)
        cands = self.store.list_fallback_backfill_candidates(limit=eff_batch, min_score=min_score)
        recent = self.store.recent_items(limit=240)
        prof_summary = profile_summary_text(self.profile, lang=eff_lang)

        upgraded = 0
        failed = 0
        errors: list[str] = []
        for item in cands:
            old_cid = item.cluster_id
            await self._enrich_thin_content_async(item)
            bf_tracked = self._attach_release_tracked_commits(item, recent)
            pre_s, matched = pre_score_item(item, self.profile, self.store)
            item.score = max(float(item.score or 0.0), pre_s)
            item.tags = list(dict.fromkeys(list(item.tags) + matched))[:12]
            related = self._merge_related_items(find_related_items(item, recent), bf_tracked)
            cap_tok = _LLM_BUDGET_CAP_CTX.set((0, True))
            res_tok = _LLM_USAGE_RESERVED_CTX.set(False)
            try:
                ctx_copy = contextvars.copy_context()
                analysis = await asyncio.to_thread(
                    ctx_copy.run,
                    self.llm.analyze_item,
                    item,
                    profile_summary=prof_summary,
                    related_items=related,
                    lang=eff_lang,
                )
                apply_analysis_to_item(
                    item,
                    analysis,
                    store=self.store,
                    p0_threshold=self.settings.delivery.p0_threshold,
                    p1_threshold=self.settings.delivery.p1_threshold,
                    lang=eff_lang,
                )
                item.metadata.pop("backfill_last_error", None)
                outbox_entries = self.dispatcher.build_item_outbox_entries(item)
                self.store.update_item_with_outbox(
                    item,
                    outbox_entries,
                    reconcile_clusters=[old_cid, item.cluster_id],
                )
                upgraded += 1
            except LLMError as exc:
                failed += 1
                err_s = redact_secrets(str(exc))[:240]
                errors.append(f"{item.item_id[:8]}: {err_s}")
                item.metadata["backfill_attempts"] = int(item.metadata.get("backfill_attempts") or 0) + 1
                item.metadata["backfill_last_error"] = exc.category
                self.store.update_item(item)
            finally:
                _LLM_USAGE_RESERVED_CTX.reset(res_tok)
                _LLM_BUDGET_CAP_CTX.reset(cap_tok)

        if upgraded > 0:
            try:
                await self.dispatcher.flush_async(limit=15)
            except Exception:
                pass

        usage_after = self.store.get_llm_usage_today()
        return {
            "upgraded": upgraded,
            "failed": failed,
            "cap_reached": False,
            "remaining_backlog": self.store.count_fallback_backlog(min_score=min_score),
            "usage": usage_after,
            "errors": errors[:8],
        }

    def recluster_corpus(self, *, limit: int = 240, threshold: float = 0.56) -> dict[str, Any]:
        """Idempotent cross-lingual event reclustering over stored regular signals preserving GitHub repo isolation."""
        items = [
            it
            for it in self.store.recent_items(limit=limit)
            if it.source_type not in {"hunter_github", "hunter_web"}
            and not (it.source_type == "webpage_watch" and (it.metadata or {}).get("change_type") != "diff")
        ]
        # Anchor higher-score / LLM-analyzed items first as canonical cluster hubs
        items.sort(
            key=lambda x: (
                0 if (x.analysis or {}).get("analysis_mode") == "llm" else 1,
                -float(x.score or 0.0),
                x.collected_at,
            )
        )
        hubs: list[tuple[Item, str, str]] = []
        used_hub_cids: set[str] = set()
        merged_count = 0
        split_count = 0
        for it in items:
            is_gh_repo = it.source_type in {"horizon_github_release", "horizon_github_commit", "github_trending"}
            it_is_commit = it.source_type == "horizon_github_commit"
            it_repo = _extract_repo_slug(it) if is_gh_repo else ""
            it_text = _bilingual_event_text(it)
            best_sim = 0.0
            best_hub: Item | None = None
            for h_item, h_repo, h_text in hubs:
                h_is_gh = h_item.source_type in {"horizon_github_release", "horizon_github_commit", "github_trending"}
                if is_gh_repo or h_is_gh:
                    if it_repo != h_repo or not it_repo:
                        continue
                    if it_is_commit != (h_item.source_type == "horizon_github_commit"):
                        continue
                if not _within_event_window(it, h_item, max_hours=72.0):
                    continue
                sim = compute_bilingual_event_match_score(it_text, h_text)
                if sim > best_sim:
                    best_sim = sim
                    best_hub = h_item
            if best_hub is not None and best_sim >= threshold and best_hub.cluster_id:
                if it.cluster_id != best_hub.cluster_id:
                    it.cluster_id = best_hub.cluster_id
                    self.store.update_item(it)
                    merged_count += 1
            else:
                # If this item previously shared a cluster_id with a hub it no longer matches, split it cleanly!
                if not it.cluster_id or it.cluster_id in used_hub_cids:
                    old_shared = bool(it.cluster_id and it.cluster_id in used_hub_cids)
                    raw_ev = str((it.analysis or {}).get("event_key") or it.title[:80]).strip()
                    if it_repo and it_is_commit:
                        uniq_ev = f"{it_repo}:commit:{raw_ev}:{it.item_id[:8]}"
                    elif it_repo:
                        uniq_ev = f"{it_repo}:{raw_ev}:{it.item_id[:8]}"
                    else:
                        uniq_ev = f"{raw_ev}:{it.item_id[:8]}"
                    it.cluster_id = self.store.upsert_cluster(
                        event_key=uniq_ev,
                        title=str((it.analysis or {}).get("chinese_title") or it.title),
                        score=float(it.score or 0.0),
                        tags=list(it.tags),
                        summary=str((it.analysis or {}).get("summary_zh") or it.summary[:240]),
                    )
                    self.store.update_item(it)
                    if old_shared:
                        split_count += 1
                used_hub_cids.add(it.cluster_id)
                hubs.append((it, it_repo, it_text))

        self.store.reconcile_cluster_counts()
        multi_clusters = sum(1 for cl in self.store.list_clusters(limit=300) if int(cl.get("item_count") or 0) > 1)
        return {
            "scanned": len(items),
            "merged_items": merged_count,
            "split_items": split_count,
            "multi_source_clusters": multi_clusters,
        }

    def record_feedback_and_adapt(self, item_id: str, label: str, note: str = "") -> dict[str, Any]:
        """Record user feedback, auto-mark negative noise read, and adapt matching profile topic weights within [0.6, 2.2]."""
        item = self.store.get_item(item_id)
        if item is None:
            raise KeyError(item_id)
        self.store.record_feedback(item_id, label, note=note)
        if label in {"not_interested", "ignored", "irrelevant", "dismissed"}:
            self.store.mark_items_read([item_id], is_read=True)

        delta_map = {
            "saved": 0.05,
            "relevant": 0.05,
            "deep_research": 0.06,
            "not_interested": -0.05,
            "irrelevant": -0.05,
            "ignored": -0.02,
            "dismissed": -0.02,
        }
        delta = delta_map.get(label, 0.0)
        adapted_topics: list[dict[str, Any]] = []
        if delta != 0.0:
            prof = self.reload_profile()
            tags_l = {t.lower() for t in item.tags if t.lower() != "ai-industry"}
            if not tags_l:
                _, matched = pre_score_item(item, prof, None)
                tags_l = {t.lower() for t in matched if t.lower() != "ai-industry"}
            changed = False
            new_topics = []
            for topic in prof.topics:
                if topic.enabled and topic.id.lower() in tags_l and topic.id.lower() != "ai-industry":
                    old_w = round(float(topic.weight), 2)
                    new_w = round(max(0.6, min(2.2, old_w + delta)), 2)
                    if new_w != old_w:
                        changed = True
                        adapted_topics.append({"id": topic.id, "name": topic.name, "old_weight": old_w, "new_weight": new_w})
                    new_topics.append(topic.model_copy(update={"weight": new_w}))
                else:
                    new_topics.append(topic)
            if changed:
                self.save_profile(prof.model_copy(update={"topics": new_topics}))
        return {
            "status": "recorded",
            "item_id": item_id,
            "label": label,
            "adapted_topics": adapted_topics,
        }

    def mute_source(self, source_name: str, *, mute: bool = True) -> dict[str, Any]:
        """Add or remove a source from UserProfile.muted_sources (persisted in SQLite)."""
        src = str(source_name or "").strip()[:160]
        if not src:
            raise ValueError("Source name is required")
        prof = self.reload_profile()
        existing = list(prof.muted_sources)
        if mute:
            if not any(s.strip().lower() == src.lower() for s in existing):
                existing.append(src)
        else:
            existing = [s for s in existing if s.strip().lower() != src.lower()]
        updated = self.save_profile(prof.model_copy(update={"muted_sources": existing[:80]}))
        return {
            "status": "muted" if mute else "unmuted",
            "source": src,
            "muted_sources": updated.muted_sources,
            "profile": updated.model_dump(mode="json"),
        }

    def mute_keyword(self, keyword: str, *, mute: bool = True) -> dict[str, Any]:
        """Add or remove a keyword from UserProfile.muted_keywords (persisted in SQLite)."""
        kw = str(keyword or "").strip()[:80]
        if not kw:
            raise ValueError("Keyword is required")
        prof = self.reload_profile()
        existing = list(prof.muted_keywords)
        if mute:
            if not any(k.strip().lower() == kw.lower() for k in existing):
                existing.append(kw)
        else:
            existing = [k for k in existing if k.strip().lower() != kw.lower()]
        updated = self.save_profile(prof.model_copy(update={"muted_keywords": existing[:120]}))
        return {
            "status": "muted" if mute else "unmuted",
            "keyword": kw,
            "muted_keywords": updated.muted_keywords,
            "profile": updated.model_dump(mode="json"),
        }

    async def trial_and_promote_candidates_async(
        self,
        *,
        max_promote: int = 3,
        min_quality: float = 8.5,
    ) -> dict[str, Any]:
        """Safely trial-fetch top Hunter candidates (SSRF-safe) and promote verified live sources into active Radar."""
        cands = [
            c
            for c in self.store.list_candidate_sources(status="candidate", limit=30)
            if float(c.get("quality_score") or 0.0) >= float(min_quality)
            and str(c.get("source_kind") or "").lower() in {"horizon_github_release", "horizon_rss", "rss", "atom"}
        ]
        promoted: list[dict[str, Any]] = []
        skipped: list[dict[str, Any]] = []

        for cand in cands:
            if len(promoted) >= max(1, int(max_promote)):
                break
            cid = str(cand["candidate_id"])
            kind = str(cand.get("source_kind") or "").lower()
            url = str(cand.get("url") or "").strip()
            name = str(cand.get("name") or url[:80]).strip()
            repo = ""
            if kind == "horizon_github_release":
                parts = [p for p in urlsplit(url).path.strip("/").split("/") if p]
                if len(parts) < 2:
                    skipped.append({"candidate_id": cid, "name": name, "reason": "invalid_repo_url"})
                    continue
                repo = f"{parts[0]}/{parts[1]}"

            # Live SSRF-safe trial fetch BEFORE promotion
            trial_cfg = SourceConfig(
                kind=kind,
                name=name,
                url=url,
                repo=repo,
                max_items=3,
                enabled=True,
                tags=["hunter-promoted", "github-oss" if repo else "ai-industry"],
            )
            try:
                trial_items, trial_errs = await fetch_source_with_diagnostics(
                    trial_cfg,
                    hours=24 * 60,  # 60-day trial window to confirm real release/feed cadence
                    timeout=min(12.0, self.settings.request_timeout_seconds),
                )
            except Exception as exc:
                skipped.append({"candidate_id": cid, "name": name, "reason": redact_secrets(str(exc))[:140]})
                continue

            if trial_errs or not trial_items:
                skipped.append({
                    "candidate_id": cid,
                    "name": name,
                    "reason": ("; ".join(trial_errs)[:120] if trial_errs else "trial_returned_0_items"),
                })
                continue

            res = await self.promote_candidate_async(cid)
            if res.get("status") in {"promoted", "already_active"}:
                promoted.append({
                    "candidate_id": cid,
                    "name": name,
                    "trial_items": len(trial_items),
                    "status": res.get("status"),
                })
            else:
                skipped.append({"candidate_id": cid, "name": name, "reason": str(res.get("error") or "promote_failed")[:140]})

        return {
            "evaluated": len(promoted) + len(skipped),
            "promoted_count": len(promoted),
            "promoted": promoted,
            "skipped": skipped[:10],
        }

    def run_retention_cleanup(self, *, keep_voice_files: int = 120) -> dict[str, Any]:
        """Prune unreferenced cached TTS audio files beyond active voice_broadcasts archive to bound disk usage."""
        vdir = self.voice_cache_dir
        if not vdir.is_dir():
            return {"removed_voice_files": 0, "kept_voice_files": 0}
        active_files = {
            str(b.get("audio_filename") or "")
            for b in self.store.list_voice_broadcasts(limit=max(20, min(keep_voice_files, 120)))
            if b.get("audio_filename")
        }
        removed = 0
        kept = 0
        for f in sorted(vdir.glob("*.mp3"), key=lambda p: p.stat().st_mtime, reverse=True):
            if f.name in active_files or kept < 12:
                kept += 1
                continue
            try:
                f.unlink()
                removed += 1
            except OSError:
                pass
        return {"removed_voice_files": removed, "kept_voice_files": kept}

    def run_backup_and_verify(self, *, record_job: bool = True) -> dict[str, Any]:
        """Execute online SQLite backup + read-only restore integrity verification drill."""
        backup_dir = self.settings.db_path.parent / "backups"
        res = self.store.backup_and_verify(backup_dir, keep_count=self.settings.delivery.backup_keep_count)
        if record_job:
            date_key = datetime.now(ZoneInfo(self.settings.delivery.timezone)).strftime("%Y-%m-%d")
            self.store.record_scheduler_job(
                "backup_verify",
                window_key=date_key if res["integrity_ok"] else "",
                status="ok" if res["integrity_ok"] else "error",
                summary=f"备份已校验 ({res['verified_items']} 条情报, {res['size_bytes'] // 1024} KB)" if res["integrity_ok"] else "备份完整性校验失败",
                error=res.get("error", ""),
            )
        return res

    async def run_scheduled_maintenance_tick_async(self, *, now_utc: datetime | None = None) -> dict[str, Any]:
        """Atomic, timezone-aware, retry-safe scheduler tick for briefs, daily Hunter, and backup drills."""
        pol = self.settings.delivery
        tz = ZoneInfo(pol.timezone)
        now_local = (now_utc or datetime.now(timezone.utc)).astimezone(tz)
        date_key = now_local.strftime("%Y-%m-%d")
        week_key = now_local.strftime("%Y-W%W")
        month_key = now_local.strftime("%Y-%m")
        executed: list[str] = []

        # 1. Scheduled Daily Briefings (dedicated `sched-` window key so manual previews never suppress scheduled push)
        for bh in sorted(set(int(h) % 24 for h in (pol.daily_brief_hours or [8, 20]))):
            if now_local.hour == bh:
                wkey = f"sched-daily-{date_key}-h{bh:02d}"
                if self.store.claim_scheduler_window("daily_brief", wkey):
                    try:
                        b = await self.generate_and_save_briefing_async(kind="daily", days=1, window_key=wkey, enqueue_delivery=True)
                        self.store.finish_scheduler_window("daily_brief", window_key=wkey, ok=True, summary=b["title"])
                        executed.append(f"daily_brief:{wkey}")
                    except Exception as exc:
                        self.store.finish_scheduler_window("daily_brief", window_key=wkey, ok=False, error=redact_secrets(str(exc)))

        # 2. Scheduled Weekly Briefing
        if now_local.weekday() == pol.weekly_brief_weekday and now_local.hour == pol.weekly_brief_hour:
            wkey = f"sched-weekly-{week_key}"
            if self.store.claim_scheduler_window("weekly_brief", wkey):
                try:
                    b = await self.generate_and_save_briefing_async(kind="weekly", days=7, window_key=wkey, enqueue_delivery=True)
                    self.store.finish_scheduler_window("weekly_brief", window_key=wkey, ok=True, summary=b["title"])
                    executed.append(f"weekly_brief:{wkey}")
                except Exception as exc:
                    self.store.finish_scheduler_window("weekly_brief", window_key=wkey, ok=False, error=redact_secrets(str(exc)))

        # 3. Scheduled Monthly Briefing
        if now_local.day == pol.monthly_brief_day and now_local.hour == 9:
            wkey = f"sched-monthly-{month_key}"
            if self.store.claim_scheduler_window("monthly_brief", wkey):
                try:
                    b = await self.generate_and_save_briefing_async(kind="monthly", days=30, window_key=wkey, enqueue_delivery=True)
                    self.store.finish_scheduler_window("monthly_brief", window_key=wkey, ok=True, summary=b["title"])
                    executed.append(f"monthly_brief:{wkey}")
                except Exception as exc:
                    self.store.finish_scheduler_window("monthly_brief", window_key=wkey, ok=False, error=redact_secrets(str(exc)))

        # 4. Daily Bounded Hunter Active Discovery + Safe Trial-Collect Promotion
        if now_local.hour == pol.hunter_daily_hour:
            if self.store.claim_scheduler_window("hunter", date_key):
                try:
                    hrep = await self.hunt_async()
                    t_res = await self.trial_and_promote_candidates_async(max_promote=2, min_quality=8.5)
                    self.store.finish_scheduler_window(
                        "hunter",
                        window_key=date_key,
                        ok=True,
                        summary=f"发现 {hrep.candidates_added} 候选源 ({hrep.stop_reason}) · 试采转正 {t_res['promoted_count']} 个",
                    )
                    executed.append(f"hunter:{date_key}")
                except Exception as exc:
                    self.store.finish_scheduler_window("hunter", window_key=date_key, ok=False, error=redact_secrets(str(exc)))

        # 5. Hourly Persistent LLM Backfill Queue (drains fallback backlog without daily call cap)
        bf_unlimited = int(self.settings.llm_max_items_per_run) <= 0
        bf_min_score = 0.0 if bf_unlimited else pol.p2_threshold
        bf_batch = 50 if bf_unlimited else 20
        if self.llm.enabled and self.store.count_fallback_backlog(min_score=bf_min_score) > 0:
            bf_key = f"{date_key}-h{now_local.hour:02d}"
            if self.store.claim_scheduler_window("llm_backfill", bf_key):
                try:
                    bf_res = await self.run_llm_backfill_async(batch_size=bf_batch, daily_call_cap=0)
                    self.store.finish_scheduler_window(
                        "llm_backfill",
                        window_key=bf_key,
                        ok=True,
                        summary=f"补跑精析 {bf_res['upgraded']} 条 · 剩余积压 {bf_res['remaining_backlog']} 条",
                    )
                    executed.append(f"llm_backfill:{bf_key}")
                except Exception as exc:
                    self.store.finish_scheduler_window("llm_backfill", window_key=bf_key, ok=False, error=redact_secrets(str(exc)))

        # 6. Daily Online SQLite Backup + Restore Integrity Drill + Retention Cleanup
        if now_local.hour == pol.backup_daily_hour:
            if self.store.claim_scheduler_window("backup_verify", date_key):
                try:
                    res = self.run_backup_and_verify(record_job=False)
                    ret = self.run_retention_cleanup()
                    self.store.finish_scheduler_window(
                        "backup_verify",
                        window_key=date_key,
                        ok=bool(res["integrity_ok"]),
                        summary=(
                            f"备份已校验 ({res['verified_items']} 条情报, {res['size_bytes'] // 1024} KB · 清理旧音频 {ret['removed_voice_files']})"
                            if res["integrity_ok"]
                            else "备份完整性校验失败"
                        ),
                        error=res.get("error", ""),
                    )
                    executed.append(f"backup_verify:{date_key}")
                except Exception as exc:
                    self.store.finish_scheduler_window(
                        "backup_verify",
                        window_key=date_key,
                        ok=False,
                        summary="备份完整性校验异常",
                        error=redact_secrets(str(exc)),
                    )

        return {"local_time": now_local.isoformat(), "executed": executed}

    async def update_delivery_settings_async(
        self,
        *,
        policy_updates: dict[str, Any] | None = None,
        apprise_urls_text: str | None = None,
        ntfy_auth: str | None = None,
        reddit_client_id: str | None = None,
        reddit_client_secret: str | None = None,
    ) -> dict[str, Any]:
        """Safely update delivery thresholds/quiet hours/channels, validate SSRF & schemes, and store secrets with 0600 mode."""
        cur = self.settings.delivery.model_dump(mode="json")
        allowed_fields = {
            "language",
            "timezone",
            "p0_threshold",
            "p1_threshold",
            "p2_threshold",
            "quiet_hours_start",
            "quiet_hours_end",
            "p0_bypass_quiet_hours",
            "max_pushes_per_hour",
            "max_pushes_per_day",
            "ntfy_base_url",
            "ntfy_topic",
            "daily_brief_hours",
            "weekly_brief_weekday",
            "weekly_brief_hour",
            "hunter_daily_hour",
            "backup_daily_hour",
            "voice_enabled",
            "voice_engine",
            "voice_name",
            "voice_rate",
            "voice_address_title",
            "voice_auto_on_collect",
            "voice_min_tier",
            "mobile_public_base_url",
            "tailscale_allowed_login",
            "daily_llm_call_cap",
            "llm_provider",
            "agy_model",
            "agy_fallback_to_aurelis",
            "agu_strategy",
            "agu_exclude_accounts",
        }
        prev_language = normalize_language(cur.get("language"))
        explicit_voice = bool(policy_updates and policy_updates.get("voice_name") is not None)
        explicit_title = bool(policy_updates and policy_updates.get("voice_address_title") is not None)
        new_webhook_secret: str | None = None
        if policy_updates and "webhook_url" in policy_updates and policy_updates["webhook_url"] is not None:
            wurl = str(policy_updates["webhook_url"]).strip()
            if wurl:
                _, host, port = validate_http_url_syntax(wurl, allow_localhost_ports=self.dispatcher.allow_localhost_webhook_ports)
                if (host, port) not in (self.dispatcher.allow_localhost_webhook_ports or set()):
                    await resolve_and_validate_host(host, port)
                new_webhook_secret = wurl
            else:
                new_webhook_secret = ""
            cur["webhook_url"] = ""

        for k, v in (policy_updates or {}).items():
            if k not in allowed_fields or v is None:
                continue
            if k == "ntfy_base_url":
                nurl = str(v).strip()
                # 设置页回传的是脱敏后的显示值；原样回传视为未修改，避免覆盖真实地址。
                if nurl and nurl == ntfy_display_url(cur.get("ntfy_base_url")):
                    continue
                if NTFY_HIDDEN_MARK in nurl:
                    raise ValueError("ntfy 地址中的 *** 是隐藏内容的占位符，修改时请填写完整地址")
                if nurl:
                    parsed = urlsplit(nurl)
                    if parsed.username or parsed.password:
                        raise ValueError("ntfy_base_url 禁止内嵌用户名或密码，请使用 0600 凭据文件")
                    nhost = (parsed.hostname or "").lower()
                    nport = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
                    allow_ntfy_local = {(nhost, nport)} if nhost in {"127.0.0.1", "localhost"} else None
                    _, host, port = validate_http_url_syntax(nurl, allow_localhost_ports=allow_ntfy_local)
                    if (host, port) not in (allow_ntfy_local or set()):
                        await resolve_and_validate_host(host, port)
                cur[k] = nurl
            elif k in {"quiet_hours_start", "quiet_hours_end"}:
                if not re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d", str(v).strip()):
                    raise ValueError(f"{k} 必须为 HH:MM 格式（如 23:00）")
                cur[k] = str(v).strip()
            elif k == "language":
                cur[k] = normalize_language(str(v))
            elif k == "voice_engine":
                cur[k] = normalize_voice_engine(str(v))
            elif k == "voice_name":
                cur[k] = normalize_voice_name(str(v))
            elif k == "voice_rate":
                cur[k] = normalize_voice_rate(str(v))
            elif k == "voice_min_tier":
                tv = str(v).strip().upper()
                cur[k] = tv if tv in {"P0", "P1", "P2"} else "P1"
            elif k == "voice_address_title":
                cur[k] = str(v).strip()[:24] or resolve_address_title("", cur.get("language", "zh-CN"))
            elif k == "mobile_public_base_url":
                murl = str(v).strip().rstrip("/")
                if murl:
                    mp = urlsplit(murl)
                    if mp.scheme.lower() not in {"http", "https"} or not mp.hostname or mp.username or mp.password:
                        raise ValueError("mobile_public_base_url 必须为合法无凭据 HTTP/HTTPS 地址")
                cur[k] = murl
            elif k == "tailscale_allowed_login":
                cur[k] = str(v).strip()[:120]
            elif k == "daily_llm_call_cap":
                cur[k] = max(0, min(1000, int(v)))
            elif k == "llm_provider":
                pv = str(v).strip().lower()
                if pv not in {"aurelis", "agy_cli"}:
                    raise ValueError("llm_provider 仅支持 'aurelis' 或 'agy_cli'")
                cur[k] = pv
            elif k == "agy_model":
                cur[k] = str(v).strip()[:80] or "gemini-4-hydrogen-low"
            elif k == "agy_fallback_to_aurelis":
                cur[k] = bool(v)
            elif k == "agu_strategy":
                st = str(v).strip()
                if st not in {"weekly_headroom", "concurrent_balance", "session_sticky", "sticky_priority", "manual_current"}:
                    raise ValueError("agu_strategy 不合法")
                cur[k] = st
            elif k == "agu_exclude_accounts":
                if not isinstance(v, list):
                    raise ValueError("agu_exclude_accounts 必须为字符串列表")
                cur[k] = [str(x).strip()[:64] for x in v if str(x).strip()][:16]
            else:
                cur[k] = v

        new_language = normalize_language(cur.get("language"))
        if new_language != prev_language:
            if not explicit_voice:
                cur["voice_name"] = resolve_voice_for_lang(cur.get("voice_name"), new_language)
            if not explicit_title:
                cur_title = str(cur.get("voice_address_title") or "").strip()
                if new_language == "en" and cur_title in {"", "指挥官"}:
                    cur["voice_address_title"] = "Commander"
                elif new_language == "zh-CN" and cur_title in {"", "Commander"}:
                    cur["voice_address_title"] = "指挥官"

        # The ntfy token belongs to the address it was entered for and never follows an address change.
        if ntfy_auth is not None:
            ntfy_auth = ntfy_auth.strip()
            if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in ntfy_auth):
                raise ValueError("ntfy 令牌不能包含换行或控制字符")
            if ntfy_auth and not ntfy_origin(cur["ntfy_base_url"]):
                raise ValueError("请先填写 ntfy 服务地址，再填写令牌")
            cur["ntfy_auth_origin"] = ntfy_origin(cur["ntfy_base_url"]) if ntfy_auth else ""
        elif not read_secret_file(cur["ntfy_auth_file"], require_strict_mode=False):
            cur["ntfy_auth_origin"] = ""
        elif not cur["ntfy_auth_origin"]:
            cur["ntfy_auth_origin"] = ntfy_origin(self.settings.delivery.ntfy_base_url)

        new_policy = self.settings.delivery.model_validate(cur)
        if not (0.0 <= new_policy.p2_threshold <= new_policy.p1_threshold <= new_policy.p0_threshold <= 10.0):
            raise ValueError("阈值需满足 0 <= P2 <= P1 <= P0 <= 10")
        ZoneInfo(new_policy.timezone)

        if apprise_urls_text is not None:
            cleaned_lines = await validate_apprise_urls_async(
                apprise_urls_text.splitlines(), allow_localhost_ports=self.dispatcher.allow_localhost_webhook_ports
            )
            write_secret_file_0600(
                new_policy.apprise_urls_file,
                ("\n".join(cleaned_lines) + "\n") if cleaned_lines else "",
            )

        if ntfy_auth is not None:
            write_secret_file_0600(new_policy.ntfy_auth_file, (ntfy_auth + "\n") if ntfy_auth else "")

        if new_webhook_secret is not None:
            write_secret_file_0600(
                new_policy.webhook_url_file,
                (new_webhook_secret + "\n") if new_webhook_secret else "",
            )

        if reddit_client_id is not None and reddit_client_secret is not None:
            cid = reddit_client_id.strip()
            csec = reddit_client_secret.strip()
            if cid and csec:
                write_secret_file_0600(
                    "data/secrets/reddit.oauth",
                    json.dumps({"client_id": cid, "client_secret": csec}, indent=2) + "\n",
                )

        self.settings.delivery = new_policy
        self.dispatcher.policy = new_policy
        self.llm.configure_provider(
            provider=new_policy.llm_provider,
            agy_model=new_policy.agy_model,
            agy_fallback_to_aurelis=new_policy.agy_fallback_to_aurelis,
            agu_strategy=new_policy.agu_strategy,
            agu_exclude_accounts=new_policy.agu_exclude_accounts,
        )
        self.settings.persist_delivery_policy()
        return self.ops_status()

    async def send_test_notification_async(self, *, lang: str | None = None) -> list[dict[str, Any]]:
        eff_lang = normalize_language(lang or self.settings.delivery.language)
        return await send_test_notification_async(
            self.settings.delivery,
            allow_localhost_webhook_ports=self.dispatcher.allow_localhost_webhook_ports,
            lang=eff_lang,
        )

    def ops_status(self) -> dict[str, Any]:
        """Aggregated automation, backup restore audit, and public-whitelist delivery status (ZERO secrets echoed)."""
        reddit_raw = read_secret_file("data/secrets/reddit.oauth", require_strict_mode=True)
        reddit_ok = False
        if reddit_raw:
            try:
                rd = json.loads(reddit_raw)
                reddit_ok = bool(rd.get("client_id") and rd.get("client_secret"))
            except Exception:
                reddit_ok = False
        legacy_count = sum(
            1
            for it in self.store.all_items()
            if not it.analysis
            or (
                not (it.analysis or {}).get("analysis_mode")
                and not (it.analysis or {}).get("chinese_title")
                and not (it.analysis or {}).get("summary_zh")
            )
        )
        pol = self.settings.delivery
        ch_summary = channel_status_summary(pol)
        public_policy = {
            "language": normalize_language(pol.language),
            "timezone": pol.timezone,
            "p0_threshold": pol.p0_threshold,
            "p1_threshold": pol.p1_threshold,
            "p2_threshold": pol.p2_threshold,
            "quiet_hours_start": pol.quiet_hours_start,
            "quiet_hours_end": pol.quiet_hours_end,
            "p0_bypass_quiet_hours": pol.p0_bypass_quiet_hours,
            "max_pushes_per_hour": pol.max_pushes_per_hour,
            "max_pushes_per_day": pol.max_pushes_per_day,
            "ntfy_base_url": ch_summary["ntfy"]["base_url"],
            "ntfy_topic": pol.ntfy_topic,
            "daily_brief_hours": list(pol.daily_brief_hours),
            "weekly_brief_weekday": pol.weekly_brief_weekday,
            "weekly_brief_hour": pol.weekly_brief_hour,
            "hunter_daily_hour": pol.hunter_daily_hour,
            "backup_daily_hour": pol.backup_daily_hour,
            "backup_keep_count": pol.backup_keep_count,
            "voice_enabled": pol.voice_enabled,
            "voice_engine": normalize_voice_engine(pol.voice_engine),
            "voice_name": normalize_voice_name(pol.voice_name),
            "voice_rate": normalize_voice_rate(pol.voice_rate),
            "voice_address_title": pol.voice_address_title,
            "voice_auto_on_collect": pol.voice_auto_on_collect,
            "voice_min_tier": pol.voice_min_tier,
            "mobile_public_base_url": pol.mobile_public_base_url,
            "tailscale_allowed_login": pol.tailscale_allowed_login,
            "daily_llm_call_cap": int(pol.daily_llm_call_cap),
            "llm_provider": pol.llm_provider,
            "agy_model": pol.agy_model,
            "agy_fallback_to_aurelis": bool(pol.agy_fallback_to_aurelis),
            "agu_strategy": pol.agu_strategy,
            "agu_exclude_accounts": list(pol.agu_exclude_accounts),
        }
        return {
            "delivery_policy": public_policy,
            "channels": ch_summary,
            "scheduler_jobs": self.store.list_scheduler_jobs(),
            "backup_audits": self.store.list_backup_audits(limit=10),
            "llm_usage_today": self.store.get_llm_usage_today(),
            "fallback_backlog": self.store.count_fallback_backlog(
                min_score=0.0 if int(self.settings.llm_max_items_per_run) <= 0 else pol.p2_threshold
            ),
            "reddit_oauth_configured": reddit_ok,
            "legacy_count": legacy_count,
            "voice_clients_connected": self.voice_hub.active_clients,
            "voice_catalog": ALLOWED_VOICES,
            "voice_catalog_meta": ALLOWED_VOICES_META,
        }

    def generate_brief_report(
        self,
        days: int = 1,
        enqueue_delivery: bool = False,
        *,
        lang: str | None = None,
    ) -> str:
        eff_lang = normalize_language(lang or self.settings.delivery.language)
        if eff_lang == "en":
            if days <= 1:
                title, kind = "ARGUS Daily Intelligence Briefing", "daily"
            elif days <= 7:
                title, kind = f"ARGUS Weekly Report (Last {days}d)", "weekly"
            else:
                title, kind = f"ARGUS Monthly Report (Last {days}d)", "monthly"
        else:
            if days <= 1:
                title, kind = "ARGUS 每日情报简报", "daily"
            elif days <= 7:
                title, kind = f"ARGUS 周报（近 {days} 天）", "weekly"
            else:
                title, kind = f"ARGUS 月报（近 {days} 天）", "monthly"
        md = generate_period_report(self.store, self.llm, days=days, title=title, lang=eff_lang)
        if enqueue_delivery:
            window_key = f"{days}d-{datetime.now(timezone.utc).date().isoformat()}"
            self.dispatcher.enqueue_digest(title=title, markdown=md, tier="P2", window_key=window_key, kind=kind)
            self.dispatcher.flush()
        return md
