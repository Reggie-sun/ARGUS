"""Compatibility facade for ARGUS source parsing & SSRF URL validation."""

from __future__ import annotations

import html
import re
import xml.etree.ElementTree as ET
from email.utils import parsedate_to_datetime

from .config import SourceConfig
from .horizon_adapter import SourceError
from .models import Item
from .security import UnsafeURLError, validate_http_url_syntax


def _safe_http_url(url: str) -> str:
    try:
        validate_http_url_syntax(url)
    except UnsafeURLError as exc:
        raise SourceError(str(exc)) from exc
    return url


def _clean_html(value: str) -> str:
    value = re.sub(r"(?is)<(script|style|noscript).*?>.*?</\1>", " ", value or "")
    value = re.sub(r"(?s)<[^>]+>", " ", value)
    return html.unescape(re.sub(r"\s+", " ", value)).strip()


def _date(value: str) -> str:
    if not value:
        return ""
    try:
        return parsedate_to_datetime(value).isoformat()
    except (TypeError, ValueError, OverflowError):
        return value[:80]


def parse_feed(data: bytes, source: SourceConfig) -> list[Item]:
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise SourceError(f"invalid XML feed from {source.name}") from exc
    items: list[Item] = []

    def children(node: ET.Element, name: str) -> list[ET.Element]:
        return [child for child in list(node) if child.tag.rsplit("}", 1)[-1] == name]

    root_name = root.tag.rsplit("}", 1)[-1].lower()
    if root_name == "rss":
        channel = next((child for child in list(root) if child.tag.rsplit("}", 1)[-1] == "channel"), root)
        entries = children(channel, "item")
    else:
        entries = children(root, "entry")
    for entry in entries[: source.max_items]:
        values: dict[str, list[str]] = {}
        for child in list(entry):
            key = child.tag.rsplit("}", 1)[-1]
            text = "".join(child.itertext()).strip() if child.text or list(child) else ""
            if key == "link" and child.attrib.get("href"):
                text = child.attrib["href"]
            values.setdefault(key, []).append(text)
        title = (values.get("title") or [""])[0]
        link = (values.get("link") or values.get("id") or [""])[0]
        content = (values.get("description") or values.get("summary") or values.get("content") or [""])[0]
        published = (values.get("pubDate") or values.get("published") or values.get("updated") or [""])[0]
        if title or link:
            items.append(
                Item(
                    source=source.name,
                    source_type=source.kind,
                    title=_clean_html(title),
                    url=link,
                    content=_clean_html(content),
                    published_at=_date(published),
                    tags=list(source.tags),
                    metadata={"source_kind": source.kind},
                )
            )
    return items
