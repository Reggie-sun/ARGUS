"""SSRF-safe Webpage / Pricing / Version / Policy Change Detector."""

from __future__ import annotations

import asyncio
import difflib
import hashlib
import re
from datetime import datetime, timezone

import trafilatura
from bs4 import BeautifulSoup

from .models import Item, WebpageWatchConfig, stable_item_id
from .security import SecurityError, create_safe_async_client, redact_secrets, safe_async_request, sanitize_untrusted_text
from .store import Store


def normalize_webpage_text(html_text: str, css_selector: str = "") -> str:
    """Extract stable visible text ignoring volatile script/style/nonce noise."""
    target_html = html_text
    if css_selector:
        soup = BeautifulSoup(html_text, "html.parser")
        nodes = soup.select(css_selector)
        if nodes:
            target_html = "\n".join(str(n) for n in nodes)
    extracted = trafilatura.extract(target_html, include_comments=False, include_tables=True)
    if not extracted:
        soup = BeautifulSoup(target_html, "html.parser")
        for tag in soup(["script", "style", "noscript", "svg"]):
            tag.decompose()
        extracted = soup.get_text("\n", strip=True)
    lines = [re.sub(r"\s+", " ", ln).strip() for ln in (extracted or "").splitlines()]
    lines = [ln for ln in lines if ln]
    return "\n".join(lines)[:80_000]


def compute_unified_diff(old_text: str, new_text: str, max_lines: int = 80) -> str:
    diff = list(
        difflib.unified_diff(
            old_text.splitlines(),
            new_text.splitlines(),
            fromfile="previous",
            tofile="current",
            n=2,
            lineterm="",
        )
    )
    if not diff:
        return ""
    return "\n".join(diff[:max_lines])


async def check_webpage_watch(watch: WebpageWatchConfig, store: Store, timeout: float = 20.0) -> tuple[Item | None, str | None]:
    """Fetch a watched webpage safely, compare against SQLite snapshot, and emit an Item on change."""
    if not watch.enabled:
        return None, None
    try:
        async with create_safe_async_client(timeout=timeout) as client:
            resp = await safe_async_request(client, "GET", watch.url)
            if resp.status_code >= 400:
                return None, f"watch {watch.watch_id}: HTTP {resp.status_code}"
        normalized = normalize_webpage_text(resp.text, css_selector=watch.css_selector)
        if not normalized:
            return None, f"watch {watch.watch_id}: empty extracted content"
        digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
        prev = store.latest_webpage_snapshot(watch.watch_id)

        if prev is None:
            store.save_webpage_snapshot(watch.watch_id, watch.url, digest, normalized, diff_summary="[initial baseline]")
            baseline_item = Item(
                item_id=stable_item_id(f"watch:{watch.watch_id}:baseline", watch.url, digest),
                source=f"WebWatch: {watch.name}",
                source_type="webpage_watch",
                title=f"[基线建立] {watch.name} 页面快照已采集 ({digest[:8]})",
                url=watch.url,
                content=sanitize_untrusted_text(f"已建立 {watch.name} ({watch.url}) 初始基线快照 (hash={digest[:12]}). 摘录:\n{normalized[:2500]}", 6000),
                published_at=datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
                tags=list(watch.tags) + [watch.category, "webpage-baseline"],
                metadata={"source_kind": "webpage_watch", "watch_id": watch.watch_id, "change_type": "baseline", "content_hash": digest},
            )
            return baseline_item, None

        if prev["content_hash"] == digest:
            return None, None

        diff_text = compute_unified_diff(prev["normalized_text"], normalized)
        store.save_webpage_snapshot(watch.watch_id, watch.url, digest, normalized, diff_summary=diff_text)
        changed_item = Item(
            item_id=stable_item_id(f"watch:{watch.watch_id}:diff", watch.url, digest),
            source=f"WebWatch: {watch.name}",
            source_type="webpage_watch",
            title=f"[页面变更检测] {watch.name} 内容/价格/政策发生更新 ({digest[:8]})",
            url=watch.url,
            content=sanitize_untrusted_text(
                f"监控目标 {watch.name} ({watch.url}) 发生实质文本变更 (old={prev['content_hash'][:10]} -> new={digest[:10]}).\n变更差异:\n{diff_text}",
                12_000,
            ),
            published_at=datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
            tags=list(watch.tags) + [watch.category, "webpage-change"],
            metadata={
                "source_kind": "webpage_watch",
                "watch_id": watch.watch_id,
                "change_type": "diff",
                "old_hash": prev["content_hash"],
                "new_hash": digest,
                "diff": diff_text,
            },
        )
        return changed_item, None
    except SecurityError as exc:
        return None, f"watch {watch.watch_id}: blocked by security policy ({exc})"
    except Exception as exc:
        return None, f"watch {watch.watch_id}: {type(exc).__name__}: {redact_secrets(str(exc))[:180]}"


async def check_all_watches_async(watches: list[WebpageWatchConfig], store: Store, timeout: float = 20.0) -> tuple[list[Item], list[str]]:
    results = await asyncio.gather(*[check_webpage_watch(w, store, timeout=timeout) for w in watches if w.enabled])
    items: list[Item] = []
    errors: list[str] = []
    for item, err in results:
        if item is not None:
            items.append(item)
        if err:
            errors.append(err)
    return items, errors
