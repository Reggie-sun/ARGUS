"""Regression tests for split GitHub Commits ("修没修") vs Releases ("现在能升级了") subscriptions."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient

from argus.analytics import classify_item_dimensions, serialize_item_summary
from argus.config import Settings, SourceConfig
from argus.delivery import OutboxDispatcher
from argus.horizon_adapter import (
    SourceError,
    _fetch_horizon_github_commit,
    _fetch_horizon_github_release,
    github_commits_atom_url,
    parse_github_repo_and_branch,
)
from argus.intelligence import (
    apply_analysis_to_item,
    build_match_reasons,
    explain_score_breakdown,
    find_related_items,
    find_releases_after_commit,
    find_tracked_commits_for_release,
    is_near_duplicate,
    pre_score_item,
)
from argus.models import DeliveryPolicy, FactClaim, IntelligenceAnalysis, Item, PriorityTier, TimelinessLevel
from argus.pipeline import Pipeline
from argus.security import ResolvedDestination, SecurityError
from argus.store import Store
from argus.web import create_app


def _sample_commits_atom(now: datetime, *, branch: str = "main") -> bytes:
    t1 = (now - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    t2 = (now - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <id>tag:github.com,2008:/Thysrael/Horizon/commits/{branch}</id>
  <link type="application/atom+xml" rel="self" href="https://github.com/Thysrael/Horizon/commits/{branch}.atom"/>
  <title>Recent Commits to Horizon:{branch}</title>
  <updated>{t1}</updated>
  <entry>
    <id>tag:github.com,2008:Grit::Commit/a4cb7c18461e6a39425bb90a3ecc1fcbe2c923db</id>
    <link type="text/html" rel="alternate" href="https://github.com/Thysrael/Horizon/commit/a4cb7c18461e6a39425bb90a3ecc1fcbe2c923db"/>
    <title>fix(scrapers): count returned Bluesky posts and restore RSS retries o…</title>
    <updated>{t1}</updated>
    <author><name>Thysrael</name></author>
    <content type="html">&lt;pre&gt;fix(scrapers): count returned Bluesky posts and restore RSS retries only on success&lt;/pre&gt;</content>
  </entry>
  <entry>
    <id>tag:github.com,2008:Grit::Commit/ea700181d230c0c6fb2ccbfc0a7b424af4c28ae8</id>
    <link type="text/html" rel="alternate" href="https://github.com/Thysrael/Horizon/commit/ea700181d230c0c6fb2ccbfc0a7b424af4c28ae8"/>
    <title>fix(scrapers): read Bluesky pages past 100 and stop repeated RSS rate…</title>
    <updated>{t2}</updated>
    <author><name>AlveeeRahman</name></author>
    <content type="html">&lt;pre&gt;fix(scrapers): read Bluesky pages past 100 and stop repeated RSS rate-limit waits (#531)

* fix(bluesky): read further pages when fetch_limit is above 100&lt;/pre&gt;</content>
  </entry>
</feed>""".encode("utf-8")


def _sample_releases_atom(now: datetime, *, tag: str = "v2.1.1", body: str = "Includes Bluesky pagination fix (#531)") -> bytes:
    ts = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <id>tag:github.com,2008:https://github.com/Thysrael/Horizon/releases</id>
  <title>Release notes from Horizon</title>
  <updated>{ts}</updated>
  <entry>
    <id>tag:github.com,2008:Repository/1162410458/{tag}</id>
    <updated>{ts}</updated>
    <link rel="alternate" type="text/html" href="https://github.com/Thysrael/Horizon/releases/tag/{tag}"/>
    <title>{tag}: Bluesky Pagination &amp; RSS Fix</title>
    <content type="html">&lt;p&gt;{body}&lt;/p&gt;</content>
  </entry>
</feed>""".encode("utf-8")


def _make_analysis(title: str, score: float, event_key: str, *, mode: str = "llm") -> IntelligenceAnalysis:
    return IntelligenceAnalysis(
        chinese_title=title,
        english_title=title,
        summary_zh=f"{title} 摘要内容用于测试。",
        summary_en=f"{title} summary for test.",
        facts=[FactClaim(statement=f"Confirmed: {title}", source_ids=["S1"], quote_or_detail="evidence")],
        inferences=[],
        rumors=[],
        model_judgment=f"Assessment for {title}.",
        why_it_matters=f"Relevance for {title}.",
        action_items=["Verify details"],
        timeliness=TimelinessLevel.BREAKING,
        source_credibility=0.9,
        user_value_score=score,
        priority_tier=PriorityTier.P0 if score >= 8.5 else PriorityTier.P1,
        topic_tags=["github-oss"],
        event_key=event_key,
        analysis_mode=mode,
        evidence_sources={"S1": {"source": "GitHub", "title": title, "url": "https://github.com/Thysrael/Horizon"}},
    )


def test_parse_github_repo_and_branch_variants_and_rejections() -> None:
    assert parse_github_repo_and_branch(repo="Thysrael/Horizon") == ("Thysrael/Horizon", "")
    assert parse_github_repo_and_branch(repo="Thysrael/Horizon@main") == ("Thysrael/Horizon", "main")
    assert parse_github_repo_and_branch(url="https://github.com/Thysrael/Horizon/commits/release/v2.atom") == (
        "Thysrael/Horizon",
        "release/v2",
    )
    assert parse_github_repo_and_branch(url="https://github.com/Thysrael/Horizon/tree/dev") == ("Thysrael/Horizon", "dev")
    # Explicit branch ending in .atom is preserved (not stripped like commits/<branch>.atom URL suffix)
    assert parse_github_repo_and_branch(repo="Thysrael/Horizon@foo.atom") == ("Thysrael/Horizon", "foo.atom")
    assert github_commits_atom_url("Thysrael/Horizon") == "https://github.com/Thysrael/Horizon/commits.atom"
    assert github_commits_atom_url("Thysrael/Horizon", "release/v2") == (
        "https://github.com/Thysrael/Horizon/commits/release/v2.atom"
    )

    with pytest.raises(SecurityError):
        parse_github_repo_and_branch(url="https://evil.example.com/Thysrael/Horizon/commits.atom")
    for bad_branch in ("../secret", "main.", ".hidden", "feature/foo.lock", "main@{0}", "a//b", "/main", "main/"):
        with pytest.raises(ValueError):
            parse_github_repo_and_branch(repo=f"Thysrael/Horizon@{bad_branch}")
    with pytest.raises(ValueError):
        parse_github_repo_and_branch(url="https://github.com/Thysrael/Horizon/commits/a//b.atom")


def test_fetch_github_commits_atom_extracts_untruncated_subject_sha_branch_and_prs() -> None:
    now = datetime.now(timezone.utc)
    xml_bytes = _sample_commits_atom(now, branch="main")
    cfg = SourceConfig(
        kind="horizon_github_commit",
        name="Horizon Commits",
        repo="Thysrael/Horizon",
        max_items=5,
        tags=["github-oss"],
    )
    fake_resp = httpx.Response(200, content=xml_bytes, headers={"content-type": "application/atom+xml; charset=utf-8"})
    with patch("argus.horizon_adapter.safe_async_request", new=AsyncMock(return_value=fake_resp)) as mock_req:
        items, errs = asyncio.run(_fetch_horizon_github_commit(cfg, since=now - timedelta(days=2), timeout=10.0))

    assert errs == []
    assert mock_req.await_args.args[2] == "https://github.com/Thysrael/Horizon/commits.atom"
    assert len(items) == 2

    first, second = items
    assert first.source_type == "horizon_github_commit"
    assert "only on success" in first.title  # Untruncated from <content>, not cut off at '…'
    assert first.metadata["github_stream"] == "commit"
    assert first.metadata["repo"] == "Thysrael/Horizon"
    assert first.metadata["branch"] == "main"
    assert first.metadata["short_sha"] == "a4cb7c18"
    assert first.metadata["upgrade_ready"] is False
    assert "github-commit" in first.tags

    assert "#531" in second.metadata["pr_numbers"]
    assert second.metadata["short_sha"] == "ea700181"
    assert "read Bluesky pages past 100" in second.title

    # HTML / non-Atom payload is strictly rejected
    html_resp = httpx.Response(200, content=b"<!doctype html><html><body>err</body></html>", headers={"content-type": "text/html"})
    with patch("argus.horizon_adapter.safe_async_request", new=AsyncMock(return_value=html_resp)):
        with pytest.raises(SourceError):
            asyncio.run(_fetch_horizon_github_commit(cfg, since=now - timedelta(days=2), timeout=10.0))


def test_commit_vs_release_dedup_clustering_priority_cap_and_push_gating(tmp_path: Path) -> None:
    store = Store(tmp_path / "argus.sqlite3")
    policy = DeliveryPolicy(
        obsidian_dir=str(tmp_path / "obsidian"),
        ntfy_base_url="http://127.0.0.1:18521",
        ntfy_topic="argus-intel",
        p0_threshold=8.2,
        p1_threshold=6.5,
    )
    dispatcher = OutboxDispatcher(store, policy)
    now = datetime.now(timezone.utc)

    commit1 = Item(
        source="Horizon Commits",
        source_type="horizon_github_commit",
        title="Thysrael/Horizon@main commit ea700181: fix(scrapers): read Bluesky pages past 100 (#531)",
        url="https://github.com/Thysrael/Horizon/commit/ea700181d230c0c6fb2ccbfc0a7b424af4c28ae8",
        content="fix(scrapers): read Bluesky pages past 100 (#531)",
        published_at=(now - timedelta(hours=3)).isoformat(),
        tags=["github-oss", "github-commit"],
        metadata={
            "source_kind": "horizon_github_commit",
            "github_stream": "commit",
            "repo": "Thysrael/Horizon",
            "branch": "main",
            "is_default_branch": True,
            "commit_sha": "ea700181d230c0c6fb2ccbfc0a7b424af4c28ae8",
            "short_sha": "ea700181",
            "pr_numbers": ["#531"],
            "merged_pr_numbers": ["#531"],
            "upgrade_ready": False,
        },
        score=9.5,
    )
    commit2 = Item(
        source="Horizon Commits",
        source_type="horizon_github_commit",
        title="Thysrael/Horizon@main commit a4cb7c18: fix(scrapers): read Bluesky pages past 100 follow-up",
        url="https://github.com/Thysrael/Horizon/commit/a4cb7c18461e6a39425bb90a3ecc1fcbe2c923db",
        content="follow-up fix for Bluesky pages",
        published_at=(now - timedelta(hours=2)).isoformat(),
        tags=["github-oss", "github-commit"],
        metadata={
            "source_kind": "horizon_github_commit",
            "github_stream": "commit",
            "repo": "Thysrael/Horizon",
            "branch": "main",
            "is_default_branch": True,
            "commit_sha": "a4cb7c18461e6a39425bb90a3ecc1fcbe2c923db",
            "short_sha": "a4cb7c18",
            "pr_numbers": [],
            "merged_pr_numbers": [],
            "upgrade_ready": False,
        },
        score=7.0,
    )
    release = Item(
        source="Horizon Releases",
        source_type="horizon_github_release",
        title="Thysrael/Horizon released v2.1.1: fix(scrapers): read Bluesky pages past 100 (#531)",
        url="https://github.com/Thysrael/Horizon/releases/tag/v2.1.1",
        content="Release v2.1.1 ships fix(scrapers): read Bluesky pages past 100 (#531).",
        published_at=now.isoformat(),
        tags=["github-oss", "github-release"],
        metadata={
            "source_kind": "horizon_github_release",
            "github_stream": "release",
            "repo": "Thysrael/Horizon",
            "tag": "v2.1.1",
            "upgrade_ready": True,
        },
        score=9.2,
    )

    # Distinct SHAs do NOT near-duplicate each other, and a Release NEVER dedups against a Commit
    assert is_near_duplicate(commit2, [commit1]) is None
    assert is_near_duplicate(release, [commit1, commit2]) is None
    assert find_related_items(commit1, [commit1, release]) == []

    # High-score commit is capped at P1 (never P0 urgent push!)
    apply_analysis_to_item(
        commit1,
        _make_analysis("Horizon 主分支修复 Bluesky 翻页", 9.6, "horizon-bluesky-fix"),
        store=store,
        p0_threshold=8.2,
        p1_threshold=6.5,
    )
    assert commit1.priority_tier == "P1"
    assert commit1.score <= 8.1
    assert commit1.metadata["score_audit"]["cap_reason"] == "github_commit_unreleased_cap"
    commit_entries = dispatcher.build_item_outbox_entries(commit1)
    assert [e["channel"] for e in commit_entries] == ["obsidian"]
    store.upsert_item(commit1)
    store.upsert_item(commit2)

    # Release tracks prior commits from the same repo and confirms #531 in Release Notes
    tracked = find_tracked_commits_for_release(release, [commit1, commit2], max_commits=8)
    assert len(tracked) == 2
    assert tracked[0]["short_sha"] == "ea700181"
    assert tracked[0]["matched_in_notes"] is True
    assert "#531" in tracked[0]["matched_refs"]
    assert tracked[1]["matched_in_notes"] is False
    release.metadata["tracked_commits_since_prev_release"] = tracked

    # Release stays in a separate cluster from Commit and IS eligible for P0 upgrade push!
    apply_analysis_to_item(
        release,
        _make_analysis("Horizon 发布 v2.1.1 可升级", 9.6, "horizon-bluesky-fix"),
        store=store,
        p0_threshold=8.2,
        p1_threshold=6.5,
    )
    assert release.priority_tier == "P0"
    assert release.cluster_id != commit1.cluster_id
    rel_entries = dispatcher.build_item_outbox_entries(release)
    assert {e["channel"] for e in rel_entries} == {"obsidian", "ntfy"}

    # Match reasons and score breakdown reflect separated semantics
    c_reasons = build_match_reasons(commit1, None)
    assert any("未发版" in r["zh"] for r in c_reasons)
    r_reasons = build_match_reasons(release, None)
    assert any("发版可升级" in r["zh"] and "1" in r["zh"] for r in r_reasons)
    sb_rel = explain_score_breakdown(release, Settings(db_path=tmp_path / "x.db").profile, store)
    assert sb_rel["tracked_release_boost"] == 1.0
    sb_com = explain_score_breakdown(commit1, Settings(db_path=tmp_path / "x.db").profile, store)
    assert "未发版提交封顶 P1" in sb_com["formula"]

    # Reverse lookup from Commit -> Release confirms upgrade is now available
    later = find_releases_after_commit(commit1, [commit1, release])
    assert len(later) == 1
    assert later[0]["tag"] == "v2.1.1"
    assert later[0]["matched_in_notes"] is True


def test_same_repo_commits_and_releases_coexist_via_manual_api_and_item_detail(tmp_path: Path) -> None:
    now = datetime.now(timezone.utc)
    settings = Settings(
        db_path=tmp_path / "argus.sqlite3",
        obsidian_dir=tmp_path / "obsidian",
        llm_enabled=False,
        sources=[
            SourceConfig(
                kind="horizon_github_release",
                name="Horizon Releases",
                repo="Thysrael/Horizon",
                max_items=3,
                tags=["github-oss"],
            )
        ],
        webpage_watches=[],
    )
    pipe = Pipeline(settings)
    app = create_app(pipeline_override=pipe)
    cli = TestClient(app)
    csrf = {"Origin": "http://testserver"}

    # Manually subscribe to Horizon Commits for the SAME repo already configured for Releases!
    commits_xml = _sample_commits_atom(now, branch="main")
    atom_resp = httpx.Response(200, content=commits_xml, headers={"content-type": "application/atom+xml"})
    with (
        patch(
            "argus.pipeline.resolve_and_validate_host",
            new=AsyncMock(return_value=ResolvedDestination(hostname="github.com", port=443, ips=["140.82.121.4"])),
        ),
        patch("argus.pipeline.safe_async_request", new=AsyncMock(return_value=atom_resp)),
    ):
        r_add = cli.post(
            "/api/sources/manual",
            json={"kind": "horizon_github_commit", "name": "Horizon Commits", "target": "Thysrael/Horizon@main", "tags": ["github-oss"]},
            headers=csrf,
        )
    assert r_add.status_code == 200
    assert r_add.json()["status"] == "promoted"
    assert "修没修" in r_add.json()["verification"]

    # active_sources() MUST keep BOTH Horizon Releases AND Horizon Commits for Thysrael/Horizon!
    active = pipe.active_sources()
    kinds_for_horizon = {(s.kind, s.repo.lower(), s.branch.lower()) for s in active if s.repo.lower() == "thysrael/horizon"}
    assert ("horizon_github_release", "thysrael/horizon", "") in kinds_for_horizon
    assert ("horizon_github_commit", "thysrael/horizon", "main") in kinds_for_horizon

    # SSRF / non-github host is rejected
    r_bad = cli.post(
        "/api/sources/manual",
        json={"kind": "horizon_github_commit", "name": "Evil", "target": "https://127.0.0.1/a/b"},
        headers=csrf,
    )
    assert r_bad.status_code in {400, 422}

    # Check item detail API: before release -> released=False, releases_subscribed=True; after release -> released=True!
    commit_item = Item(
        source="Horizon Commits",
        source_type="horizon_github_commit",
        title="Thysrael/Horizon@main commit ea700181: fix(scrapers): read Bluesky pages past 100 (#531)",
        url="https://github.com/Thysrael/Horizon/commit/ea700181d230c0c6fb2ccbfc0a7b424af4c28ae8",
        content="fix(scrapers): read Bluesky pages past 100 (#531)",
        published_at=(now - timedelta(hours=2)).isoformat(),
        tags=["github-oss", "github-commit"],
        metadata={
            "github_stream": "commit",
            "repo": "Thysrael/Horizon",
            "branch": "main",
            "commit_sha": "ea700181d230c0c6fb2ccbfc0a7b424af4c28ae8",
            "short_sha": "ea700181",
            "pr_numbers": ["#531"],
            "upgrade_ready": False,
        },
        score=7.0,
        priority_tier="P1",
        analysis={"analysis_mode": "fallback", "source_credibility": 0.6},
    )
    pipe.store.upsert_item(commit_item)

    detail_before = cli.get(f"/api/items/{commit_item.item_id}").json()
    assert detail_before["github_stream"] == "commit"
    assert detail_before["github_release_status"]["release_state"] == "unreleased"
    assert detail_before["github_release_status"]["has_newer_release"] is False
    assert detail_before["github_release_status"]["fix_confirmed_in_release"] is False
    assert detail_before["github_release_status"]["releases_subscribed"] is True

    # Unrelated Release ships without citing #531 or ea700181 -> has_newer_release=True, fix_confirmed_in_release=False!
    unrelated_rel = Item(
        source="Horizon Releases",
        source_type="horizon_github_release",
        title="Thysrael/Horizon released v2.1.1-hotfix",
        url="https://github.com/Thysrael/Horizon/releases/tag/v2.1.1-hotfix",
        content="Docs typo fix only.",
        published_at=(now - timedelta(minutes=30)).isoformat(),
        tags=["github-oss", "github-release"],
        metadata={
            "github_stream": "release",
            "repo": "Thysrael/Horizon",
            "tag": "v2.1.1-hotfix",
            "release_available": True,
            "upgrade_ready": True,
            "is_prerelease": False,
        },
        score=7.5,
        priority_tier="P1",
        analysis={"analysis_mode": "fallback", "source_credibility": 0.6},
    )
    pipe.store.upsert_item(unrelated_rel)

    detail_unconfirmed = cli.get(f"/api/items/{commit_item.item_id}").json()
    assert detail_unconfirmed["github_release_status"]["release_state"] == "newer_release_unconfirmed"
    assert detail_unconfirmed["github_release_status"]["has_newer_release"] is True
    assert detail_unconfirmed["github_release_status"]["fix_confirmed_in_release"] is False

    # Now an official stable Release ships citing #531 -> confirmed_stable!
    rel_item = Item(
        source="Horizon Releases",
        source_type="horizon_github_release",
        title="Thysrael/Horizon released v2.1.2",
        url="https://github.com/Thysrael/Horizon/releases/tag/v2.1.2",
        content="Includes Bluesky pagination fix (#531).",
        published_at=now.isoformat(),
        tags=["github-oss", "github-release"],
        metadata={
            "github_stream": "release",
            "repo": "Thysrael/Horizon",
            "tag": "v2.1.2",
            "release_available": True,
            "upgrade_ready": True,
            "is_prerelease": False,
        },
        score=8.6,
        priority_tier="P0",
        analysis={"analysis_mode": "fallback", "source_credibility": 0.6},
    )
    pipe.store.upsert_item(rel_item)

    detail_after = cli.get(f"/api/items/{commit_item.item_id}").json()
    assert detail_after["github_release_status"]["release_state"] == "confirmed_stable"
    assert detail_after["github_release_status"]["fix_confirmed_in_release"] is True
    assert detail_after["github_release_status"]["later_releases"][0]["tag"] == "v2.1.2"
    assert detail_after["github_release_status"]["later_releases"][0]["matched_in_notes"] is True

    rel_detail = cli.get(f"/api/items/{rel_item.item_id}").json()
    assert rel_detail["github_stream"] == "release"
    assert rel_detail["upgrade_ready"] is True
    assert rel_detail["release_available"] is True


def test_prerelease_feature_branch_isolation_and_url_only_static_dedup(tmp_path: Path) -> None:
    now = datetime.now(timezone.utc)

    # 1. Pre-release sets upgrade_ready=False, release_available=True, is_prerelease=True
    pre_xml = _sample_releases_atom(now, tag="v2.2.0-rc.1", body="Preview includes Bluesky fix (#531)")
    pre_cfg = SourceConfig(kind="horizon_github_release", name="Horizon Releases", repo="Thysrael/Horizon", max_items=3)
    pre_resp = httpx.Response(200, content=pre_xml, headers={"content-type": "application/atom+xml"})
    with patch("argus.horizon_adapter.safe_async_request", new=AsyncMock(return_value=pre_resp)):
        rel_items, errs = asyncio.run(_fetch_horizon_github_release(pre_cfg, since=now - timedelta(days=2), timeout=10.0))
    assert errs == [] and len(rel_items) == 1
    pre_rel = rel_items[0]
    assert pre_rel.metadata["is_prerelease"] is True
    assert pre_rel.metadata["release_available"] is True
    assert pre_rel.metadata["upgrade_ready"] is False

    # 2. Non-default feature branch commit is NOT linked to Release unless explicitly referenced in Notes
    feat_unmentioned = Item(
        source="Horizon Feature Commits",
        source_type="horizon_github_commit",
        title="Thysrael/Horizon@feature/exp commit 11223344: wip experimental parser",
        url="https://github.com/Thysrael/Horizon/commit/11223344556677889900aabbccddeeff00112233",
        content="wip experimental parser (#999)",
        published_at=(now - timedelta(hours=1)).isoformat(),
        metadata={
            "github_stream": "commit",
            "repo": "Thysrael/Horizon",
            "branch": "feature/exp",
            "is_default_branch": False,
            "commit_sha": "11223344556677889900aabbccddeeff00112233",
            "short_sha": "11223344",
            "pr_numbers": ["#999"],
        },
    )
    feat_mentioned = Item(
        source="Horizon Feature Commits",
        source_type="horizon_github_commit",
        title="Thysrael/Horizon@feature/bsky commit ea700181: fix Bluesky pagination (#531)",
        url="https://github.com/Thysrael/Horizon/commit/ea700181d230c0c6fb2ccbfc0a7b424af4c28ae8",
        content="fix Bluesky pagination (#531)",
        published_at=(now - timedelta(hours=2)).isoformat(),
        metadata={
            "github_stream": "commit",
            "repo": "Thysrael/Horizon",
            "branch": "feature/bsky",
            "is_default_branch": False,
            "commit_sha": "ea700181d230c0c6fb2ccbfc0a7b424af4c28ae8",
            "short_sha": "ea700181",
            "pr_numbers": ["#531"],
        },
    )
    tracked = find_tracked_commits_for_release(pre_rel, [feat_unmentioned, feat_mentioned])
    assert [t["short_sha"] for t in tracked] == ["ea700181"]
    pre_rel.metadata["tracked_commits_since_prev_release"] = tracked
    pre_reasons = build_match_reasons(pre_rel, None)
    assert any("预发布" in r["zh"] and "发版可升级" not in r["zh"] for r in pre_reasons)

    # Pre-release summary exposes upgrade_ready=False & release_available=True
    summ = serialize_item_summary(pre_rel, classify_item_dimensions(pre_rel, []))
    assert summ["is_prerelease"] is True
    assert summ["release_available"] is True
    assert summ["upgrade_ready"] is False

    # 3. Static URL-only GitHub config (repo="") deduplicates against dynamic source of the same repo/branch
    settings = Settings(
        db_path=tmp_path / "url_only.sqlite3",
        obsidian_dir=tmp_path / "obs",
        llm_enabled=False,
        sources=[
            SourceConfig(
                kind="horizon_github_release",
                name="Horizon Releases URL-only",
                url="https://github.com/Thysrael/Horizon/releases.atom",
                repo="",
            ),
            SourceConfig(
                kind="horizon_github_commit",
                name="Horizon Commits URL-only",
                url="https://github.com/Thysrael/Horizon/commits/main.atom",
                repo="",
            ),
        ],
        webpage_watches=[],
    )
    pipe = Pipeline(settings)
    pipe.store.upsert_dynamic_source(
        candidate_id="cand-dup-commit",
        kind="horizon_github_commit",
        name="Dup Horizon Commits",
        url="https://github.com/Thysrael/Horizon/commits/main.atom",
        repo="Thysrael/Horizon",
        status="active",
    )
    active_names = [s.name for s in pipe.active_sources()]
    assert "Horizon Commits URL-only" in active_names
    assert "Dup Horizon Commits" not in active_names

    # Commit detail also recognizes URL-only static Release subscription and pre-release state
    pipe.store.upsert_item(feat_mentioned)
    pipe.store.upsert_item(pre_rel)
    cli = TestClient(create_app(pipeline_override=pipe))
    detail_pre = cli.get(f"/api/items/{feat_mentioned.item_id}").json()
    assert detail_pre["github_release_status"]["releases_subscribed"] is True
    assert detail_pre["github_release_status"]["is_default_branch"] is False
    assert detail_pre["github_release_status"]["release_state"] == "confirmed_prerelease"
    assert detail_pre["github_release_status"]["fix_confirmed_in_release"] is False
    assert detail_pre["github_release_status"]["fix_confirmed_in_prerelease"] is True


def test_codex_round2_issue_vs_pr_sha_prefix_rc_to_stable_and_branch_case(tmp_path: Path) -> None:
    now = datetime.now(timezone.utc)

    # 1. Plain issue reference (`Fixes #531`) + `Known issue #531` in Notes MUST NOT confirm fix!
    #    AND conflicting 8th hex char `ea70018f` vs `ea700181...` MUST NOT confirm!
    issue_only_commit = Item(
        source="Horizon Commits",
        source_type="horizon_github_commit",
        title="Thysrael/Horizon@main commit ea700181: fix Bluesky pagination (Fixes #531)",
        url="https://github.com/Thysrael/Horizon/commit/ea700181d230c0c6fb2ccbfc0a7b424af4c28ae8",
        content="Fixes #531 in Bluesky pager",
        published_at=(now - timedelta(hours=4)).isoformat(),
        metadata={
            "github_stream": "commit",
            "repo": "Thysrael/Horizon",
            "branch": "main",
            "is_default_branch": True,
            "commit_sha": "ea700181d230c0c6fb2ccbfc0a7b424af4c28ae8",
            "short_sha": "ea700181",
            "pr_numbers": ["#531"],
            "merged_pr_numbers": [],
        },
    )
    tricky_rel = Item(
        source="Horizon Releases",
        source_type="horizon_github_release",
        title="Thysrael/Horizon released v2.1.3",
        url="https://github.com/Thysrael/Horizon/releases/tag/v2.1.3",
        content="Known issue #531 remains open. Reverted commit ea70018f in docs.",
        published_at=(now - timedelta(hours=2)).isoformat(),
        metadata={
            "github_stream": "release",
            "repo": "Thysrael/Horizon",
            "tag": "v2.1.3",
            "release_available": True,
            "upgrade_ready": True,
            "is_prerelease": False,
        },
    )
    rels_tricky = find_releases_after_commit(issue_only_commit, [issue_only_commit, tricky_rel])
    assert len(rels_tricky) == 1
    assert rels_tricky[0]["matched_in_notes"] is False

    # Exact SHA prefix (7 or 8 matching chars) DOES confirm
    exact_sha_rel = Item(
        source="Horizon Releases",
        source_type="horizon_github_release",
        title="Thysrael/Horizon released v2.1.4",
        url="https://github.com/Thysrael/Horizon/releases/tag/v2.1.4",
        content="Includes commit ea700181 fixing Bluesky pagination.",
        published_at=(now - timedelta(hours=1)).isoformat(),
        metadata={
            "github_stream": "release",
            "repo": "Thysrael/Horizon",
            "tag": "v2.1.4",
            "release_available": True,
            "upgrade_ready": True,
            "is_prerelease": False,
        },
    )
    rels_exact = find_releases_after_commit(issue_only_commit, [issue_only_commit, exact_sha_rel])
    assert rels_exact[0]["matched_in_notes"] is True
    assert "ea700181" in rels_exact[0]["matched_refs"]

    # 2. Commit -> RC (v2.2.0-rc.1) -> Stable (v2.2.0) bidirectional consistency
    merged_commit = Item(
        source="Horizon Commits",
        source_type="horizon_github_commit",
        title="Thysrael/Horizon@main commit abcd1234: fix(scrapers): read Bluesky pages past 100 (#531)",
        url="https://github.com/Thysrael/Horizon/commit/abcd1234567890abcdef1234567890abcdef1234",
        content="fix(scrapers): read Bluesky pages past 100 (#531)",
        published_at=(now - timedelta(hours=6)).isoformat(),
        metadata={
            "github_stream": "commit",
            "repo": "Thysrael/Horizon",
            "branch": "main",
            "is_default_branch": True,
            "commit_sha": "abcd1234567890abcdef1234567890abcdef1234",
            "short_sha": "abcd1234",
            "pr_numbers": ["#531"],
            "merged_pr_numbers": ["#531"],
        },
    )
    rc_rel = Item(
        source="Horizon Releases",
        source_type="horizon_github_release",
        title="Thysrael/Horizon released v2.2.0-rc.1",
        url="https://github.com/Thysrael/Horizon/releases/tag/v2.2.0-rc.1",
        content="RC1 includes Bluesky fix (#531).",
        published_at=(now - timedelta(hours=3)).isoformat(),
        metadata={"github_stream": "release", "repo": "Thysrael/Horizon", "tag": "v2.2.0-rc.1", "is_prerelease": True, "upgrade_ready": False},
    )
    stable_rel = Item(
        source="Horizon Releases",
        source_type="horizon_github_release",
        title="Thysrael/Horizon released v2.2.0",
        url="https://github.com/Thysrael/Horizon/releases/tag/v2.2.0",
        content="Stable release shipping Bluesky fix (#531).",
        published_at=now.isoformat(),
        metadata={"github_stream": "release", "repo": "Thysrael/Horizon", "tag": "v2.2.0", "is_prerelease": False, "upgrade_ready": True},
    )
    tracked_on_stable = find_tracked_commits_for_release(stable_rel, [merged_commit, rc_rel, stable_rel])
    assert [t["short_sha"] for t in tracked_on_stable] == ["abcd1234"]
    assert tracked_on_stable[0]["matched_in_notes"] is True
    after_from_commit = find_releases_after_commit(merged_commit, [merged_commit, rc_rel, stable_rel])
    assert after_from_commit[0]["tag"] == "v2.2.0"
    assert after_from_commit[0]["matched_in_notes"] is True

    # 3. Pre-release tag variants (`v2.0.0-preview.1`, `v2.0.0rc1`, `v2.0.0b2`) all set upgrade_ready=False
    for pre_tag in ("v2.0.0-preview.1", "v2.0.0rc1", "v2.0.0b2"):
        pxml = _sample_releases_atom(now, tag=pre_tag, body="Preview build")
        pcfg = SourceConfig(kind="horizon_github_release", name="Horizon Releases", repo="Thysrael/Horizon", max_items=3)
        presp = httpx.Response(200, content=pxml, headers={"content-type": "application/atom+xml"})
        with patch("argus.horizon_adapter.safe_async_request", new=AsyncMock(return_value=presp)):
            pitems, _ = asyncio.run(_fetch_horizon_github_release(pcfg, since=now - timedelta(days=2), timeout=10.0))
        assert pitems[0].metadata["is_prerelease"] is True, f"Expected prerelease for {pre_tag}"
        assert pitems[0].metadata["upgrade_ready"] is False, f"Expected upgrade_ready=False for {pre_tag}"

    # 4. Explicit branch subscription is conservatively marked is_default_branch=False (even if named 'main')
    explicit_cfg = SourceConfig(
        kind="horizon_github_commit",
        name="Horizon Main Explicit",
        repo="Thysrael/Horizon",
        branch="main",
        max_items=3,
    )
    cresp = httpx.Response(200, content=_sample_commits_atom(now, branch="main"), headers={"content-type": "application/atom+xml"})
    with patch("argus.horizon_adapter.safe_async_request", new=AsyncMock(return_value=cresp)):
        citems, _ = asyncio.run(_fetch_horizon_github_commit(explicit_cfg, since=now - timedelta(days=2), timeout=10.0))
    assert citems[0].metadata["is_default_branch"] is False
    assert "未发版分支提交" in citems[0].content

    # 5. Case-sensitive Git branch names (`Feature/X` vs `feature/x`) coexist in active_sources()
    case_settings = Settings(
        db_path=tmp_path / "case.sqlite3",
        obsidian_dir=tmp_path / "obs_case",
        llm_enabled=False,
        sources=[
            SourceConfig(kind="horizon_github_commit", name="Commits Upper", repo="Thysrael/Horizon", branch="Feature/X"),
        ],
        webpage_watches=[],
    )
    case_pipe = Pipeline(case_settings)
    case_pipe.store.upsert_dynamic_source(
        candidate_id="cand-lower-branch",
        kind="horizon_github_commit",
        name="Commits Lower",
        url="https://github.com/Thysrael/Horizon/commits/feature/x.atom",
        repo="Thysrael/Horizon",
        status="active",
    )
    active_branches = {s.branch for s in case_pipe.active_sources() if s.kind == "horizon_github_commit"}
    assert active_branches == {"Feature/X", "feature/x"}


def test_public_snapshot_exports_safe_github_stream_metadata_without_leaking_secrets(tmp_path: Path) -> None:
    db_path = tmp_path / "admin.sqlite3"
    snap_path = tmp_path / "public.sqlite3"
    store = Store(db_path)
    commit = Item(
        source="Horizon Commits",
        source_type="horizon_github_commit",
        title="Thysrael/Horizon@main commit ea700181: fix Bluesky pagination",
        url="https://github.com/Thysrael/Horizon/commit/ea700181d230c0c6fb2ccbfc0a7b424af4c28ae8",
        content="PRIVATE_BODY_CANARY",
        published_at=datetime.now(timezone.utc).isoformat(),
        tags=["github-oss", "github-commit"],
        metadata={
            "github_stream": "commit",
            "repo": "Thysrael/Horizon",
            "branch": "main",
            "short_sha": "ea700181",
            "upgrade_ready": False,
            "secret_canary": "TOP_SECRET_META",
        },
        score=7.0,
        priority_tier="P1",
        analysis={"analysis_mode": "fallback", "chinese_title": "Horizon 修复 Bluesky 翻页", "summary_zh": "主分支修复翻页问题。"},
    )
    store.upsert_item(commit)
    store.export_public_snapshot(snap_path)

    raw_bytes = snap_path.read_bytes()
    assert b"PRIVATE_BODY_CANARY" not in raw_bytes
    assert b"TOP_SECRET_META" not in raw_bytes

    pub_store = Store(snap_path)
    loaded = pub_store.get_item(commit.item_id)
    assert loaded is not None
    assert loaded.metadata["github_stream"] == "commit"
    assert loaded.metadata["repo"] == "Thysrael/Horizon"
    assert loaded.metadata["short_sha"] == "ea700181"
    assert loaded.metadata["upgrade_ready"] is False
    summ = serialize_item_summary(loaded, classify_item_dimensions(loaded, []))
    assert summ["github_stream"] == "commit"
    assert summ["github_ref"] == "ea700181"
