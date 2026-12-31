"""Comprehensive SEO, SSR, Sitemap, RSS, Open Graph, JSON-LD, and privacy-isolation tests for ARGUS."""

from __future__ import annotations

import ast
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from argus.models import Item, utc_now
from argus.pipeline import Pipeline
from argus.public_web import create_public_app
from argus.seo import normalize_public_base_url
from argus.store import Store
from argus.web import create_app

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_public_showcase import _seed_showcase_db

_FORBIDDEN_CANARIES = (
    "RAW_BODY_CANARY_999",
    "RAW_SIB_CANARY_888",
    "PRIVATE_ANALYSIS_CANARY_777",
    "META_CANARY_555",
    "PRIVATE_FEEDBACK_NOTE_123",
    "PRIVATE_RESEARCH_SECRET_456",
    "PRIVATE_LENS_KW",
    "Private M&A Secret Watchlist",
    "private-ma-secret",
    "PRIVATE_TOPIC_KW_888",
    "PRIVATE_BRIEF_MARKDOWN_SECRET_666",
    "PRIVATE_ONLY_BRIEF_TITLE_777",
    "PRIVATE_ONLY_BRIEF_BODY_777",
    "SpamSource",
    "SECRET_MUTED_KW",
    "javascript:alert(1)",
)


def _extract_json_ld(html_text: str) -> list[dict]:
    blocks = re.findall(r'<script type="application/ld\+json">(.*?)</script>', html_text, flags=re.DOTALL)
    assert blocks, "Expected at least one JSON-LD block"
    return [json.loads(b) for b in blocks]


def test_normalize_public_base_url_validation() -> None:
    assert normalize_public_base_url("") == ""
    assert normalize_public_base_url("https://Intel.Example.COM/") == "https://intel.example.com"
    assert normalize_public_base_url("https://intel.example.com:443/") == "https://intel.example.com"
    assert normalize_public_base_url("http://intel.example.com:8080") == "http://intel.example.com:8080"

    for bad in (
        "javascript:alert(1)",
        "ftp://intel.example.com",
        "https://user:pass@intel.example.com",
        "https://intel.example.com/subpath",
        "https://intel.example.com?x=1",
        "https://intel.example.com#frag",
    ):
        with pytest.raises(ValueError):
            normalize_public_base_url(bad)


def test_public_home_seo_meta_jsonld_hreflang_and_crawlable_index(tmp_path: Path) -> None:
    settings, db_path, ids = _seed_showcase_db(tmp_path)
    app = create_public_app(
        settings_override=settings,
        store_override=Store(db_path, read_only=True),
        public_base_url="https://intel.example.com",
    )
    client = TestClient(app)

    # Even with spoofed Host header, configured public_base_url pins all canonical/OG URLs
    res = client.get("/", headers={"Host": "evil.attacker.invalid"})
    assert res.status_code == 200
    assert res.headers.get("x-robots-tag") == "index, follow"
    assert "public" in res.headers.get("cache-control", "")
    html_zh = res.text

    assert "evil.attacker.invalid" not in html_zh
    assert '<link rel="canonical" href="https://intel.example.com/" />' in html_zh
    assert '<link rel="alternate" hreflang="zh-CN" href="https://intel.example.com/" />' in html_zh
    assert '<link rel="alternate" hreflang="en" href="https://intel.example.com/?lang=en" />' in html_zh
    assert '<link rel="alternate" hreflang="x-default" href="https://intel.example.com/" />' in html_zh
    assert 'type="application/rss+xml"' in html_zh
    assert 'href="https://intel.example.com/feed.xml"' in html_zh
    assert '<meta property="og:image" content="https://intel.example.com/static/og-cover.png" />' in html_zh
    assert '<meta name="twitter:card" content="summary_large_image" />' in html_zh
    assert '<link rel="apple-touch-icon" sizes="180x180" href="/static/apple-touch-icon.png" />' in html_zh
    assert 'id="publicSeoIndex"' in html_zh
    assert f'/items/{ids["pub"]}' in html_zh
    assert "/topics/frontier-labs" in html_zh

    # JSON-LD contains WebSite + SearchAction, Organization, and CollectionPage/ItemList
    graphs = _extract_json_ld(html_zh)
    nodes = graphs[0]["@graph"]
    by_type = {n["@type"]: n for n in nodes}
    assert "WebSite" in by_type
    assert by_type["WebSite"]["potentialAction"]["@type"] == "SearchAction"
    assert "Organization" in by_type
    assert "CollectionPage" in by_type
    item_urls = [el["url"] for el in by_type["CollectionPage"]["mainEntity"]["itemListElement"]]
    assert f"https://intel.example.com/items/{ids['pub']}" in item_urls

    # English variant updates lang, title, canonical, and English RSS discovery link
    res_en = client.get("/?lang=en")
    assert res_en.status_code == 200
    assert '<html lang="en">' in res_en.text
    assert '<link rel="canonical" href="https://intel.example.com/?lang=en" />' in res_en.text
    assert 'href="https://intel.example.com/feed.xml?lang=en"' in res_en.text

    # Zero canary leaks on home HTML
    for canary in _FORBIDDEN_CANARIES:
        assert canary not in html_zh
        assert canary not in res_en.text


def test_public_ssr_item_brief_and_topic_pages_enforce_zero_leak_and_404(tmp_path: Path) -> None:
    settings, db_path, ids = _seed_showcase_db(tmp_path)
    app = create_public_app(
        settings_override=settings,
        store_override=Store(db_path, read_only=True),
        public_base_url="https://intel.example.com",
    )
    client = TestClient(app)

    # 1. Public item SSR page (zh-CN + en)
    r_item = client.get(f"/items/{ids['pub']}")
    assert r_item.status_code == 200
    assert r_item.headers.get("x-robots-tag") == "index, follow"
    assert '<meta property="og:type" content="article" />' in r_item.text
    assert f'<link rel="canonical" href="https://intel.example.com/items/{ids["pub"]}" />' in r_item.text
    assert "OpenAI 发布公开推理评测基准套件" in r_item.text
    assert "基准套件以 Apache-2.0 协议开源。" in r_item.text
    assert f'/items/{ids["sib"]}' in r_item.text
    assert f'/?item={ids["pub"]}' in r_item.text
    assert "<style" not in r_item.text  # Strictly CSP style-src 'self' compliant

    item_ld = _extract_json_ld(r_item.text)[0]["@graph"]
    ld_types = {n["@type"] for n in item_ld}
    assert {"NewsArticle", "BreadcrumbList"} <= ld_types

    r_item_en = client.get(f"/items/{ids['pub']}?lang=en")
    assert r_item_en.status_code == 200
    assert '<html lang="en">' in r_item_en.text
    assert "OpenAI Releases Public Benchmark Suite" in r_item_en.text

    # Hidden/private/legacy/baseline items MUST return 404
    for hidden_key in ("muted_src", "muted_kw", "legacy", "baseline"):
        assert client.get(f"/items/{ids[hidden_key]}").status_code == 404
    assert client.get("/items/does-not-exist").status_code == 404

    # 2. Public briefing SSR page & private-only briefing 404
    pub_briefs = client.get("/api/briefs").json()
    assert len(pub_briefs) == 1
    pub_brief_id = pub_briefs[0]["brief_id"]
    r_brief = client.get(f"/briefs/{pub_brief_id}")
    assert r_brief.status_code == 200
    assert f'<link rel="canonical" href="https://intel.example.com/briefs/{pub_brief_id}" />' in r_brief.text
    assert f'/items/{ids["pub"]}' in r_brief.text
    assert "NewsArticle" in {n["@type"] for n in _extract_json_ld(r_brief.text)[0]["@graph"]}

    # Look up the private-only briefing ID directly from SQLite and verify SSR returns 404
    all_raw_briefs = Store(db_path, read_only=True).list_briefings(limit=10)
    priv_brief_ids = [b["brief_id"] for b in all_raw_briefs if b["brief_id"] != pub_brief_id]
    assert priv_brief_ids
    for pbid in priv_brief_ids:
        assert client.get(f"/briefs/{pbid}").status_code == 404

    # 3. Canonical public topic SSR page & custom private admin topic 404
    r_topic = client.get("/topics/frontier-labs")
    assert r_topic.status_code == 200
    assert '<link rel="canonical" href="https://intel.example.com/topics/frontier-labs" />' in r_topic.text
    assert f'/items/{ids["pub"]}' in r_topic.text
    assert "CollectionPage" in {n["@type"] for n in _extract_json_ld(r_topic.text)[0]["@graph"]}
    assert client.get("/topics/private-ma-secret").status_code == 404
    assert client.get("/topics/unknown-topic").status_code == 404

    # Zero canary leakage across all SSR pages
    for body in (r_item.text, r_item_en.text, r_brief.text, r_topic.text):
        for canary in _FORBIDDEN_CANARIES:
            assert canary not in body


def test_robots_sitemap_rss_and_xss_escaping(tmp_path: Path) -> None:
    settings, db_path, ids = _seed_showcase_db(tmp_path)
    # Seed an item with hostile XSS payload in title to verify HTML + JSON-LD + XML escaping
    writer = Store(db_path)
    writer.upsert_item(
        Item(
            item_id="pub-xss-001",
            source="OpenAI News",
            source_type="rss",
            title='Breakout </script><img src=x onerror=alert(1)> & "test"',
            url="https://openai.com/news/xss-test",
            collected_at=utc_now(),
            published_at=utc_now(),
            tags=["ai-industry"],
            score=8.1,
            priority_tier="P1",
            summary="Safe summary",
            analysis={
                "analysis_mode": "llm",
                "chinese_title": '安全测试 </script><script>alert(1)</script>',
                "summary_zh": "用于验证 JSON-LD 与 HTML 严格转义。",
            },
        )
    )

    app = create_public_app(
        settings_override=settings,
        store_override=Store(db_path, read_only=True),
        public_base_url="https://intel.example.com",
    )
    client = TestClient(app)

    # robots.txt
    rob = client.get("/robots.txt")
    assert rob.status_code == 200
    assert "User-agent: *" in rob.text
    assert "Disallow: /api/" in rob.text
    assert "Sitemap: https://intel.example.com/sitemap.xml" in rob.text

    # sitemap.xml must be valid XML containing symmetric bilingual (zh-CN + en) public URLs only
    sm = client.get("/sitemap.xml")
    assert sm.status_code == 200
    assert "application/xml" in sm.headers.get("content-type", "")
    root = ET.fromstring(sm.text)
    ns = {"sm": "http://www.sitemaps.org/schemas/sitemap/0.9"}
    locs = {el.text for el in root.findall("sm:url/sm:loc", ns)}
    assert "https://intel.example.com/" in locs
    assert "https://intel.example.com/?lang=en" in locs
    assert "https://intel.example.com/topics/ai-agent-harness" in locs
    assert "https://intel.example.com/topics/ai-agent-harness?lang=en" in locs
    assert f"https://intel.example.com/items/{ids['pub']}" in locs
    assert f"https://intel.example.com/items/{ids['pub']}?lang=en" in locs
    assert f"https://intel.example.com/items/{ids['muted_src']}" not in locs
    assert f"https://intel.example.com/items/{ids['legacy']}" not in locs
    assert "https://intel.example.com/topics/private-ma-secret" not in locs
    for canary in _FORBIDDEN_CANARIES:
        assert canary not in sm.text

    # feed.xml must be valid RSS 2.0 XML containing only public items
    feed = client.get("/feed.xml")
    assert feed.status_code == 200
    assert "application/rss+xml" in feed.headers.get("content-type", "")
    rss_root = ET.fromstring(feed.text)
    rss_links = [el.text for el in rss_root.findall("./channel/item/link")]
    assert f"https://intel.example.com/items/{ids['pub']}" in rss_links
    assert f"https://intel.example.com/items/{ids['muted_src']}" not in rss_links
    for canary in _FORBIDDEN_CANARIES:
        assert canary not in feed.text

    # XSS escaping on SSR page (no raw </script> breakout inside JSON-LD or HTML body)
    xss_page = client.get("/items/pub-xss-001")
    assert xss_page.status_code == 200
    assert "<script>alert(1)</script>" not in xss_page.text
    assert "<img src=x onerror=alert(1)>" not in xss_page.text
    # JSON-LD still parses cleanly back to original string
    parsed_ld = _extract_json_ld(xss_page.text)
    assert "</script>" in parsed_ld[0]["@graph"][0]["headline"]

    # Public API & healthz must carry X-Robots-Tag: noindex, nofollow
    assert client.get("/api/analytics/overview").headers.get("x-robots-tag") == "noindex, nofollow"
    assert client.get("/healthz").headers.get("x-robots-tag") == "noindex, nofollow"

    # Mutating HTTP methods blocked on SEO endpoints
    assert client.post("/sitemap.xml").status_code == 405
    assert client.post(f"/items/{ids['pub']}").status_code == 405


def test_private_admin_app_blocks_indexing_and_serves_static_seo_assets(tmp_path: Path) -> None:
    settings, _, _ = _seed_showcase_db(tmp_path)
    app = create_app(pipeline_override=Pipeline(settings))
    client = TestClient(app)

    rob = client.get("/robots.txt")
    assert rob.status_code == 200
    assert "Disallow: /" in rob.text
    assert rob.headers.get("x-robots-tag") == "noindex, nofollow, noarchive"

    root = client.get("/")
    assert root.status_code == 200
    assert root.headers.get("x-robots-tag") == "noindex, nofollow, noarchive"

    mob = client.get("/mobile")
    assert mob.status_code == 200
    assert mob.headers.get("x-robots-tag") == "noindex, nofollow, noarchive"
    assert '<meta name="robots" content="noindex, nofollow" />' in mob.text

    # Static OG cover & PNG icons are reachable
    for asset in ("/static/og-cover.png", "/static/apple-touch-icon.png", "/static/icon-192.png", "/static/icon-512.png", "/static/seo-page.css", "/static/seo-client.js"):
        r = client.get(asset)
        assert r.status_code == 200, f"Missing static SEO asset: {asset}"
        assert len(r.content) > 100


def test_python311_ast_syntax_compatibility() -> None:
    """Enforce pyproject.toml requires-python >=3.11 syntax compatibility across modified modules."""
    repo_root = Path(__file__).resolve().parent.parent
    for rel in ("argus/seo.py", "argus/public_web.py", "argus/web.py", "argus/store.py", "argus/cli.py"):
        src = (repo_root / rel).read_text(encoding="utf-8")
        ast.parse(src, filename=rel, feature_version=(3, 11))


def test_private_topic_tags_and_mixed_brief_titles_zero_leak_everywhere(tmp_path: Path) -> None:
    settings, db_path, ids = _seed_showcase_db(tmp_path)
    writer = Store(db_path)

    # Seed a public item that ALSO matched the admin's private custom topic `private-ma-secret`
    pub_with_priv_tag = Item(
        item_id="pub-priv-tag-001",
        source="OpenAI News",
        source_type="rss",
        title="OpenAI Enterprise API Update",
        url="https://openai.com/news/enterprise-api",
        collected_at=utc_now(),
        published_at=utc_now(),
        tags=["frontier-labs", "private-ma-secret", "Private M&A Secret Watchlist", "openai"],
        score=8.7,
        priority_tier="P0",
        cluster_id="evt-pub-cluster",
        summary="Public enterprise API update.",
        analysis={
            "analysis_mode": "llm",
            "chinese_title": "OpenAI 企业 API 重大更新",
            "summary_zh": "OpenAI 发布面向企业的新一代 API 能力。",
            "topic_tags": ["frontier-labs", "private-ma-secret"],
        },
    )
    writer.upsert_item(pub_with_priv_tag)

    # Seed a mixed briefing whose original title and custom section title contain private sensitive text
    writer.save_briefing(
        kind="daily",
        window_key="2026-12-30:zh-CN",
        title="PRIVATE_MIXED_BRIEF_TITLE_888",
        markdown="# PRIVATE_MIXED_BRIEF_BODY_888",
        sections=[
            {
                "id": "custom_private_sec",
                "title": "PRIVATE_SECTION_TITLE_888",
                "items": [
                    {
                        "item_id": "pub-priv-tag-001",
                        "title": "OpenAI Enterprise API Update",
                        "chinese_title": "OpenAI 企业 API 重大更新",
                        "source": "OpenAI News",
                        "priority_tier": "P0",
                        "score": 8.7,
                        "url": "https://openai.com/news/enterprise-api",
                    }
                ],
            }
        ],
        item_ids=["pub-priv-tag-001"],
        delivered_channels=["ntfy"],
        language="zh-CN",
    )

    # 1. Verify exported public snapshot scrubs private topic tags & private section IDs from raw SQLite bytes
    snap_path = tmp_path / "snap_priv_tag.sqlite3"
    writer.export_public_snapshot(snap_path)
    raw_bytes = snap_path.read_bytes()
    for secret in (
        b"private-ma-secret",
        b"Private M&A Secret Watchlist",
        b"PRIVATE_MIXED_BRIEF_TITLE_888",
        b"PRIVATE_SECTION_TITLE_888",
        b"custom_private_sec",
    ):
        assert secret not in raw_bytes, f"Secret {secret!r} leaked into public snapshot bytes"

    # 2. Verify live public app strips private topic tags & private brief/section IDs & titles across API, SSR, RSS, and Sitemap
    app = create_public_app(
        settings_override=settings,
        store_override=Store(db_path, read_only=True),
        public_base_url="https://intel.example.com",
    )
    client = TestClient(app)

    briefs = client.get("/api/briefs").json()
    mixed_brief = next(b for b in briefs if b["window_key"] == "2026-12-30:zh-CN")
    assert "PRIVATE_MIXED_BRIEF_TITLE_888" not in mixed_brief["title"]
    assert "2026-12-30" in mixed_brief["title"]
    assert all("PRIVATE_SECTION_TITLE_888" not in s["title"] for s in mixed_brief["sections"])
    assert all(s["id"] == "section-1" for s in mixed_brief["sections"])

    surfaces = [
        client.get("/api/briefs").text,
        client.get("/api/items/pub-priv-tag-001").text,
        client.get("/api/items?limit=50").text,
        client.get("/api/clusters").text,
        client.get("/api/analytics/overview").text,
        client.get("/api/analytics/holo").text,
        client.get("/items/pub-priv-tag-001").text,
        client.get("/items/pub-priv-tag-001?lang=en").text,
        client.get(f"/briefs/{mixed_brief['brief_id']}").text,
        client.get("/feed.xml").text,
        client.get("/sitemap.xml").text,
        client.get("/").text,
    ]
    for body in surfaces:
        assert "private-ma-secret" not in body
        assert "Private M&A Secret Watchlist" not in body
        assert "PRIVATE_MIXED_BRIEF_TITLE_888" not in body
        assert "PRIVATE_SECTION_TITLE_888" not in body
        assert "custom_private_sec" not in body


def test_public_blocks_raw_static_html_rejects_bad_host_and_invalidates_cache_on_write(tmp_path: Path) -> None:
    settings, db_path, _ = _seed_showcase_db(tmp_path)
    writer = Store(db_path)
    app = create_public_app(
        settings_override=settings,
        store_override=Store(db_path, read_only=True),
    )
    client = TestClient(app)

    # Direct access to raw static HTML templates MUST be blocked (404)
    for raw_tpl in ("/static/index.html", "/static/login.html", "/static/mobile.html", "/static/INDEX.HTML"):
        assert client.get(raw_tpl).status_code == 404

    # Malformed Host header without public_base_url fails closed with 400 (never 500)
    assert client.get("/", headers={"Host": "evil.com/path"}).status_code == 400
    assert client.get("/robots.txt", headers={"Host": "bad host:99999"}).status_code == 400

    # Cache invalidates immediately when writer inserts a new public item in WAL mode
    sm_before = client.get("/sitemap.xml", headers={"Host": "intel.example.com"})
    assert sm_before.status_code == 200
    assert "pub-live-wal-999" not in sm_before.text

    writer.upsert_item(
        Item(
            item_id="pub-live-wal-999",
            source="OpenAI News",
            source_type="rss",
            title="Live WAL Cache Invalidation Signal",
            url="https://openai.com/news/wal-live",
            collected_at=utc_now(),
            published_at=utc_now(),
            tags=["ai-industry"],
            score=9.1,
            priority_tier="P0",
            summary="New live signal.",
            analysis={"analysis_mode": "llm", "chinese_title": "实时写入缓存失效验证"},
        )
    )
    sm_after = client.get("/sitemap.xml", headers={"Host": "intel.example.com"})
    assert sm_after.status_code == 200
    assert "http://intel.example.com/items/pub-live-wal-999" in sm_after.text


def test_private_admin_remote_unauthenticated_robots_and_noindex_headers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings, _, _ = _seed_showcase_db(tmp_path)
    monkeypatch.setenv("ARGUS_API_TOKEN", "test-strong-operator-token-1234567890")
    app = create_app(pipeline_override=Pipeline(settings))
    client = TestClient(app)

    # Simulate remote/proxied unauthenticated client (non-loopback Host + X-Forwarded-For)
    remote_headers = {"Host": "admin.example.com", "X-Forwarded-For": "203.0.113.5"}

    rob = client.get("/robots.txt", headers=remote_headers)
    assert rob.status_code == 200
    assert "Disallow: /" in rob.text
    assert rob.headers.get("x-robots-tag") == "noindex, nofollow, noarchive"

    # Early-returned 401/403 responses MUST still carry X-Robots-Tag: noindex, nofollow, noarchive
    api_denied = client.get("/api/status", headers=remote_headers)
    assert api_denied.status_code in {401, 403}
    assert api_denied.headers.get("x-robots-tag") == "noindex, nofollow, noarchive"


def test_site_verification_meta_tags_injection_and_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings, db_path, _ = _seed_showcase_db(tmp_path)
    app = create_public_app(
        settings_override=settings,
        store_override=Store(db_path, read_only=True),
        public_base_url="https://intel.example.com",
        google_site_verification="testGoogleToken_123456",
        bing_site_verification="ABCDEF0123456789",
    )
    client = TestClient(app)
    html_home = client.get("/").text
    assert '<meta name="google-site-verification" content="testGoogleToken_123456" />' in html_home
    assert '<meta name="msvalidate.01" content="ABCDEF0123456789" />' in html_home

    # Verify environment variable fallback path (Global + China search engines)
    monkeypatch.setenv("ARGUS_GOOGLE_SITE_VERIFICATION", "envGoogleToken_987654")
    monkeypatch.setenv("ARGUS_BING_SITE_VERIFICATION", "9876543210FEDCBA")
    monkeypatch.setenv("ARGUS_BAIDU_SITE_VERIFICATION", "codeva-BaiduTest123")
    monkeypatch.setenv("ARGUS_SO360_SITE_VERIFICATION", "a1b2c3d4e5f60718293a4b5c6d7e8f90")
    monkeypatch.setenv("ARGUS_SOGOU_SITE_VERIFICATION", "Sogou12345")
    monkeypatch.setenv("ARGUS_TOUTIAO_SITE_VERIFICATION", "ByteDance_Verify_99")
    monkeypatch.setenv("ARGUS_SHENMA_SITE_VERIFICATION", "shenma_123456_7890")
    env_app = create_public_app(
        settings_override=settings,
        store_override=Store(db_path, read_only=True),
        public_base_url="https://intel.example.com",
    )
    env_html = TestClient(env_app).get("/").text
    assert '<meta name="applicable-device" content="pc,mobile" />' in env_html
    assert '<meta name="google-site-verification" content="envGoogleToken_987654" />' in env_html
    assert '<meta name="msvalidate.01" content="9876543210FEDCBA" />' in env_html
    assert '<meta name="baidu-site-verification" content="codeva-BaiduTest123" />' in env_html
    assert '<meta name="360-site-verification" content="a1b2c3d4e5f60718293a4b5c6d7e8f90" />' in env_html
    assert '<meta name="sogou_site_verification" content="Sogou12345" />' in env_html
    assert '<meta name="bytedance-verification-code" content="ByteDance_Verify_99" />' in env_html
    assert '<meta name="shenma-site-verification" content="shenma_123456_7890" />' in env_html

    with pytest.raises(ValueError):
        create_public_app(
            settings_override=settings,
            store_override=Store(db_path, read_only=True),
            google_site_verification='bad"><script>alert(1)</script>',
        )

