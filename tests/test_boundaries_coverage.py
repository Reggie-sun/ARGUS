"""Offline, deterministic unit/boundary tests for previously uncovered ARGUS behaviour."""

from __future__ import annotations

import asyncio
import json
import os
import socket
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

from argus import config as config_mod
from argus import horizon_adapter, hunter, intelligence, webpage_monitor
from argus.analytics import is_safe_http_url
from argus.config import Settings, SourceConfig
from argus.delivery import (
    DeliveryError,
    _load_ntfy_auth_header,
    _truncate_utf8,
    is_in_quiet_hours,
    send_apprise_message_async,
    send_ntfy_message_async,
    validate_apprise_urls_async,
)
from argus.horizon_adapter import SourceError, canonicalize_url, deduplicate_exact_urls
from argus.i18n import detect_request_language
from argus.models import DeliveryPolicy, Item, LensCriteria, WebpageWatchConfig
from argus.security import (
    ResponseTooLargeError,
    SafeAsyncTransport,
    SecurityError,
    UnsafeURLError,
    resolve_and_validate_host_sync,
    safe_async_request,
    sanitize_stored_url,
    validate_http_url_syntax,
    write_secret_file_0600,
)
from argus.sources import parse_feed
from argus.store import Store
from argus.voice import VoiceEventHub, ensure_mobile_voice_token

PUBLIC_IP = "93.184.216.34"


@pytest.fixture(autouse=True)
def _isolated_offline_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in list(os.environ):
        if name.startswith(("ARGUS_", "AURELIS_", "OPENAI_")):
            monkeypatch.delenv(name)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.chdir(tmp_path)  # the default key file is a relative data/ path

    def _no_network(*_a: object, **_k: object) -> None:
        raise AssertionError("test attempted real network access")

    monkeypatch.setattr(socket, "getaddrinfo", _no_network)
    monkeypatch.setattr(socket.socket, "connect", _no_network)


@pytest.fixture
def store(tmp_path: Path) -> Store:
    return Store(tmp_path / "argus.sqlite3")


def _write_config(tmp_path: Path, payload: object) -> Path:
    path = tmp_path / "cfg.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _load(path: Path) -> Settings:
    return Settings.load(path, load_secrets=False, create_dirs=False)


# ---------------------------------------------------------------- config


def test_settings_rejects_non_object_json(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="JSON object"):
        _load(_write_config(tmp_path, [1, 2]))


def test_env_llm_disabled_overrides_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ARGUS_LLM_ENABLED", "off")
    assert _load(_write_config(tmp_path, {"llm_enabled": True})).llm_enabled is False


def test_non_integer_env_limit_falls_back_to_configured_value(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ARGUS_MAX_ITEMS", "many")
    assert _load(_write_config(tmp_path, {"max_items_per_run": 7})).max_items_per_run == 7


def test_custom_keywords_are_appended_as_custom_topic(tmp_path: Path) -> None:
    settings = _load(_write_config(tmp_path, {"keywords": ["quantum"]}))
    assert settings.profile.topics[-1].id == "custom"
    assert "quantum" in settings.keywords


def test_keywords_exclude_disabled_topics(tmp_path: Path) -> None:
    topics = [
        {"id": "a", "name": "A", "keywords": ["on"]},
        {"id": "b", "name": "B", "keywords": ["off"], "enabled": False},
    ]
    assert _load(_write_config(tmp_path, {"profile": {"topics": topics}})).keywords == ["on"]


def test_empty_watch_list_disables_default_watches(tmp_path: Path) -> None:
    assert _load(_write_config(tmp_path, {"webpage_watches": []})).webpage_watches == []


def test_explicit_key_file_wins_over_env_and_fails_closed_when_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key_file = write_secret_file_0600(tmp_path / "k", "from-file")
    for name in ("ARGUS_LLM_API_KEY", "AURELIS_API_KEY"):
        monkeypatch.setenv(name, "from-env")
    assert config_mod.resolve_aurelis_api_key(str(key_file)) == "from-file"
    key_file.unlink()
    assert config_mod.resolve_aurelis_api_key(str(key_file)) == ""


def test_env_api_key_wins_over_default_key_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    write_secret_file_0600(config_mod.DEFAULT_LLM_KEY_FILE, "from-default-file")
    assert config_mod.resolve_aurelis_api_key(config_mod.DEFAULT_LLM_KEY_FILE) == "from-default-file"
    monkeypatch.setenv("AURELIS_API_KEY", " from-env ")
    assert config_mod.resolve_aurelis_api_key(config_mod.DEFAULT_LLM_KEY_FILE) == "from-env"


def test_persist_delivery_policy_keeps_other_keys_and_strips_webhook_secret(tmp_path: Path) -> None:
    path = _write_config(tmp_path, {"max_items_per_run": 3})
    settings = _load(path)
    settings.delivery.webhook_url = "https://hooks.example.com/secret-path"
    settings.persist_delivery_policy()
    saved = json.loads(path.read_text(encoding="utf-8"))
    assert saved["max_items_per_run"] == 3
    assert saved["delivery"]["webhook_url"] == ""
    assert list(tmp_path.glob(".cfg.json.*.tmp")) == []


# ---------------------------------------------------------------- security


@pytest.mark.parametrize(
    "url",
    ["ftp://example.com", "https://", "https://u:p@example.com", "https://example.com:0",
     "https://example.com:70000", "http://LOCALHOST./x", "http://svc.internal", "http://[::1]/", "http://10.1.1.1/"],
)
def test_url_syntax_rejects_unsafe_urls(url: str) -> None:
    with pytest.raises(UnsafeURLError):
        validate_http_url_syntax(url)
    assert is_safe_http_url(url) is False


def test_url_syntax_localhost_allowlist_is_port_specific() -> None:
    allow = {("127.0.0.1", 18521)}
    assert validate_http_url_syntax("http://127.0.0.1:18521/", allow_localhost_ports=allow)[2] == 18521
    with pytest.raises(UnsafeURLError):
        validate_http_url_syntax("http://127.0.0.1:18522/", allow_localhost_ports=allow)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("HTTPS://user:pw@Example.com:443/p?q=1", "https://example.com/p?q=1"),
        ("http://example.com:8080/", "http://example.com:8080/"),
        ("https://[2606:4700::1111]/", "https://[2606:4700::1111]/"),
        ("https://exa\x00mple.com/", "https://example.com/"),
        ("javascript:alert(1)", ""),
        ("https://example.com:99999/", ""),
        ("http://[broken", ""),
        ("", ""),
    ],
)
def test_sanitize_stored_url(raw: str, expected: str) -> None:
    assert sanitize_stored_url(raw) == expected


@pytest.mark.parametrize("ips", [[], ["10.0.0.5"], [PUBLIC_IP, "127.0.0.1"], ["garbage"]])
def test_resolver_rejects_empty_or_partly_private_answers(ips: list[str]) -> None:
    with pytest.raises(UnsafeURLError):
        resolve_and_validate_host_sync("h.example", 443, system_resolver=lambda *_: ips)


def _request(handler, url: str, method: str = "GET", **kwargs: object) -> httpx.Response:
    async def _run() -> httpx.Response:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler), trust_env=False) as client:
            return await safe_async_request(client, method, url, system_resolver=lambda *_: [PUBLIC_IP], **kwargs)

    return asyncio.run(_run())


def test_cross_origin_redirect_strips_credentials() -> None:
    seen: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        if req.url.host == "a.example":
            return httpx.Response(302, headers={"location": "https://b.example/next"})
        return httpx.Response(200, content=b"ok")

    _request(handler, "https://a.example/", headers={"Authorization": "Bearer x", "Cookie": "c=1"})
    assert "authorization" not in seen[1].headers
    assert "cookie" not in seen[1].headers


def test_303_turns_post_into_bodyless_get() -> None:
    seen: list[tuple[str, bytes]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append((req.method, req.content))
        if len(seen) == 1:
            return httpx.Response(303, headers={"location": "/done"})
        return httpx.Response(200)

    _request(handler, "https://a.example/", "POST", content=b"payload")
    assert seen == [("POST", b"payload"), ("GET", b"")]


def test_redirect_limit_is_enforced() -> None:
    with pytest.raises(UnsafeURLError, match="Too many redirects"):
        _request(lambda _r: httpx.Response(302, headers={"location": "/again"}), "https://a.example/", max_redirects=2)


def test_body_exactly_at_limit_is_accepted() -> None:
    assert _request(lambda _r: httpx.Response(200, content=b"x" * 8), "https://a.example/", max_bytes=8).content == b"x" * 8


def test_body_one_byte_over_limit_is_rejected() -> None:
    with pytest.raises(ResponseTooLargeError):
        _request(lambda _r: httpx.Response(200, content=b"x" * 9), "https://a.example/", max_bytes=8)


@pytest.mark.parametrize("max_bytes", [0, -1])
def test_non_positive_byte_limit_is_rejected(max_bytes: int) -> None:
    with pytest.raises(ValueError):
        SafeAsyncTransport(max_bytes=max_bytes)


@pytest.mark.parametrize(("method", "attempts"), [("GET", 2), ("POST", 1)])
def test_transport_retries_second_ip_only_for_idempotent_methods(method: str, attempts: int) -> None:
    seen: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req.url.host)
        raise httpx.ConnectError("down")

    async def _run() -> None:
        transport = SafeAsyncTransport(
            inner=httpx.MockTransport(handler), system_resolver=lambda *_: [PUBLIC_IP, "8.8.8.8"]
        )
        await transport.handle_async_request(httpx.Request(method, "https://a.example/"))

    with pytest.raises(httpx.ConnectError):
        asyncio.run(_run())
    assert len(seen) == attempts


# ---------------------------------------------------------------- i18n / models / voice


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        ("fr, en;q=0.8, zh;q=0.5", "en"),
        ("en;q=0, zh-TW;q=0.1", "zh-CN"),
        ("en;q=abc, zh", "zh-CN"),
        ("en;q=nan, en;q=2", "zh-CN"),
        ("*;q=0.9, en;q=0.1", "zh-CN"),
        (",;q=1,", "zh-CN"),
    ],
)
def test_accept_language_negotiation(header: str, expected: str) -> None:
    assert detect_request_language(accept_language=header) == expected


def test_explicit_language_beats_header() -> None:
    assert detect_request_language(explicit="en_US", accept_language="zh") == "en"


def test_lens_criteria_splits_dedupes_and_filters() -> None:
    criteria = LensCriteria(
        include_keywords="AI， ai;LLM；\nagent", tiers=["p0", "P9", "P0"], scope="bogus", analysis_mode="X"
    )
    assert criteria.include_keywords == ["AI", "LLM", "agent"]
    assert (criteria.tiers, criteria.scope, criteria.analysis_mode) == (["P0"], "signal", "")


@pytest.mark.parametrize(
    ("score", "expected"), [(8.5, "P0"), (8.49, "P1"), (6.5, "P1"), (6.49, "P2")]
)
def test_item_record_without_tier_derives_it_from_score(score: float, expected: str) -> None:
    row = {"source": "s", "title": "t", "url": "u", "score": score, "priority_tier": "", "tags": "{bad"}
    item = Item.from_record(row)
    assert (item.priority_tier, item.tags) == (expected, [])


def test_full_subscriber_queue_keeps_newest_events() -> None:
    async def _run() -> list[int]:
        hub = VoiceEventHub()
        queue = hub.subscribe()
        for n in range(30):
            hub.publish({"n": n})
        return [queue.get_nowait()["n"] for _ in range(queue.qsize())]

    assert asyncio.run(_run()) == list(range(6, 30))


def test_subscriber_count_never_exceeds_cap_and_unsubscribe_is_idempotent() -> None:
    async def _run() -> tuple[int, int]:
        hub = VoiceEventHub(max_subscribers=2)
        queues = [hub.subscribe() for _ in range(5)]
        full = hub.active_clients
        for queue in queues + queues:
            hub.unsubscribe(queue)
        return full, hub.active_clients

    assert asyncio.run(_run()) == (2, 0)


def test_mobile_token_is_reused_but_short_token_is_replaced(tmp_path: Path) -> None:
    path = write_secret_file_0600(tmp_path / "tok", "short")
    token = ensure_mobile_voice_token(path)
    assert len(token) >= 24
    assert ensure_mobile_voice_token(path) == token


# ---------------------------------------------------------------- delivery


@pytest.mark.parametrize(
    ("hour", "minute", "quiet"), [(8, 59, False), (9, 0, True), (16, 59, True), (17, 0, False)]
)
def test_same_day_quiet_window_is_start_inclusive_end_exclusive(hour: int, minute: int, quiet: bool) -> None:
    policy = DeliveryPolicy(timezone="UTC", quiet_hours_start="09:00", quiet_hours_end="17:00")
    now = datetime(2026, 1, 1, hour, minute, tzinfo=timezone.utc)
    assert is_in_quiet_hours(policy, now)[0] is quiet


def test_cross_midnight_quiet_window_resumes_next_day() -> None:
    policy = DeliveryPolicy(timezone="UTC", quiet_hours_start="23:00", quiet_hours_end="07:30")
    now = datetime(2026, 12, 31, 23, 30, tzinfo=timezone.utc)
    assert is_in_quiet_hours(policy, now) == (True, datetime(2027, 1, 1, 7, 30, tzinfo=timezone.utc))


@pytest.mark.parametrize(
    ("secret", "expected"),
    [("tk_abc", "Bearer tk_abc"), ("u:p", "Basic dTpw"), ("opaque", "Bearer opaque")],
)
def test_ntfy_auth_header_scheme(tmp_path: Path, secret: str, expected: str) -> None:
    path = write_secret_file_0600(tmp_path / "auth", secret)
    assert _load_ntfy_auth_header(str(path)) == {"Authorization": expected}


def test_ntfy_auth_header_absent_without_file(tmp_path: Path) -> None:
    assert _load_ntfy_auth_header(str(tmp_path / "none")) == {}


def test_utf8_truncation_never_splits_a_character() -> None:
    assert _truncate_utf8("中文字符", 7) == "中文…"
    assert _truncate_utf8("中文", 6) == "中文"


@pytest.mark.parametrize("field", ["ntfy_base_url", "ntfy_topic"])
def test_ntfy_send_requires_base_url_and_topic(field: str) -> None:
    with pytest.raises(DeliveryError, match="not configured"):
        asyncio.run(send_ntfy_message_async(DeliveryPolicy(**{field: " "}), {}))


@pytest.mark.parametrize("url", ["noscheme", "file:///etc/passwd", "json://127.0.0.1/x", "ntfy://localhost/t"])
def test_apprise_url_validation_rejects_unsafe_targets(url: str) -> None:
    with pytest.raises((ValueError, SecurityError)):
        asyncio.run(validate_apprise_urls_async([url]))


def test_apprise_send_with_only_comments_is_rejected(tmp_path: Path) -> None:
    path = write_secret_file_0600(tmp_path / "apprise", "# nothing\n\n")
    with pytest.raises(DeliveryError, match="No Apprise URLs"):
        asyncio.run(send_apprise_message_async(DeliveryPolicy(apprise_urls_file=str(path)), {}))


# ---------------------------------------------------------------- store


def _enqueue(store: Store, key: str = "k", tier: str = "P1", max_attempts: int = 4) -> str:
    return store.enqueue_outbox(
        idempotency_key=key, channel="ntfy", priority_tier=tier, payload={"k": key}, max_attempts=max_attempts
    )[0]


def test_outbox_claims_higher_priority_first(store: Store) -> None:
    for tier in ("P2", "P0", "P1"):
        _enqueue(store, tier, tier)
    assert [r["priority_tier"] for r in store.claim_due_outbox("w")] == ["P0", "P1", "P2"]


def test_expired_lease_is_reclaimed_by_another_worker(store: Store) -> None:
    outbox_id = _enqueue(store)
    store.claim_due_outbox("crashed", lease_seconds=-1)
    assert [r["outbox_id"] for r in store.claim_due_outbox("rescuer")] == [outbox_id]
    assert store.mark_outbox_sent(outbox_id, lease_owner="crashed") is False


def test_only_lease_owner_can_renew_or_fail(store: Store) -> None:
    outbox_id = _enqueue(store)
    store.claim_due_outbox("owner")
    assert store.renew_outbox_lease(outbox_id, "intruder") is False
    assert store.mark_outbox_failed(outbox_id, lease_owner="intruder", error="x") == "lease_lost"
    assert store.renew_outbox_lease(outbox_id, "owner") is True


def test_llm_budget_stops_exactly_at_cap(store: Store) -> None:
    results = [store.reserve_llm_call(daily_call_cap=2, day_key="d") for _ in range(3)]
    assert results == [True, True, False]
    assert store.get_llm_usage_today("d")["calls"] == 2


def test_llm_budget_zero_cap_reserves_nothing(store: Store) -> None:
    assert store.reserve_llm_backfill_call(daily_call_cap=0, day_key="d") is False
    assert store.get_llm_usage_today("d")["calls"] == 0


def test_llm_usage_clamps_negative_tokens_and_accumulates(store: Store) -> None:
    store.record_llm_usage(prompt_tokens=-5, completion_tokens=3, day_key="d")
    store.record_llm_usage(prompt_tokens=2, total_tokens=10, count_call=False, day_key="d")
    usage = store.get_llm_usage_today("d")
    assert (usage["calls"], usage["prompt_tokens"], usage["total_tokens"]) == (1, 2, 13)


def test_mark_read_ignores_blank_and_unknown_ids(store: Store) -> None:
    item = Item(source="s", title="t", url="https://e.example/1")
    store.upsert_item(item)
    assert store.mark_items_read(["", "  ", "ghost", item.item_id]) == 1
    assert store.read_item_ids() == {item.item_id}
    assert store.mark_items_read([item.item_id], is_read=False) == 1
    assert store.read_item_ids() == set()


def test_scheduler_window_runs_once_after_success(store: Store) -> None:
    assert store.claim_scheduler_window("job", "w1") is True
    assert store.claim_scheduler_window("job", "w1") is False
    assert store.finish_scheduler_window("job", window_key="w1", ok=True) is True
    assert store.claim_scheduler_window("job", "w1") is False


def test_scheduler_window_is_retryable_after_failure(store: Store) -> None:
    store.claim_scheduler_window("job", "w1")
    store.finish_scheduler_window("job", window_key="w1", ok=False, error="x")
    assert store.claim_scheduler_window("job", "w1") is True


def test_pair_code_is_single_use(store: Store) -> None:
    store.create_mobile_pair_code("c" * 20)
    assert store.consume_mobile_pair_code_and_create_session("c" * 20, "s" * 20) is not None
    assert store.consume_mobile_pair_code_and_create_session("c" * 20, "t" * 20) is None


def test_new_pair_code_voids_previous_unused_one(store: Store) -> None:
    store.create_mobile_pair_code("a" * 20)
    store.create_mobile_pair_code("b" * 20)
    assert store.consume_mobile_pair_code_and_create_session("a" * 20, "s" * 20) is None


@pytest.mark.parametrize(("code", "secret"), [("c" * 15, "s" * 20), ("c" * 20, "")])
def test_pairing_rejects_short_code_or_empty_secret(store: Store, code: str, secret: str) -> None:
    store.create_mobile_pair_code(code)
    assert store.consume_mobile_pair_code_and_create_session(code, secret) is None


@pytest.mark.parametrize("revoke", ["by_secret", "all"])
def test_revoked_session_no_longer_validates(store: Store, revoke: str) -> None:
    store.create_mobile_pair_code("c" * 20)
    store.consume_mobile_pair_code_and_create_session("c" * 20, "s" * 20)
    assert store.validate_mobile_session("s" * 20) is not None
    if revoke == "by_secret":
        assert store.revoke_mobile_session_by_secret("s" * 20) is True
    else:
        assert store.revoke_all_mobile_sessions() == 1
    assert store.validate_mobile_session("s" * 20) is None
    assert store.list_mobile_sessions() == []


def test_has_url_and_rebuild_fts(store: Store) -> None:
    store.upsert_item(Item(source="s", title="zebra release", url="https://e.example/z"))
    assert store.has_url(" https://e.example/z ") is True
    assert store.has_url("") is False
    assert store.rebuild_fts() == 1
    assert [i.title for i in store.search_items("zebra")] == ["zebra release"]


# ---------------------------------------------------------------- feeds / dedupe


def test_parse_atom_feed_uses_link_href_and_respects_max_items() -> None:
    data = (
        b"<feed xmlns='http://www.w3.org/2005/Atom'>"
        b"<entry><title>one</title><link href='https://e.example/1'/><summary>&lt;b&gt;hi&lt;/b&gt;</summary></entry>"
        b"<entry><title>two</title><link href='https://e.example/2'/></entry></feed>"
    )
    items = parse_feed(data, SourceConfig(kind="atom", name="n", max_items=1))
    assert [(i.title, i.url, i.content) for i in items] == [("one", "https://e.example/1", "hi")]


def test_parse_feed_rejects_malformed_xml() -> None:
    with pytest.raises(SourceError, match="invalid XML"):
        parse_feed(b"<rss>", SourceConfig(kind="rss", name="n"))


def test_canonical_url_drops_tracking_and_sorts_identifying_params() -> None:
    assert canonicalize_url("https://E.example/p/?b=2&utm_x=1&fbclid=z&a=1#frag") == "https://e.example/p?a=1&b=2"


def test_dedupe_merges_hn_rss_into_richer_horizon_item() -> None:
    rss = Item(source="Hacker News RSS", source_type="horizon_rss", title="t", url="https://e.example/a", content="x")
    hn = Item(source="HN", source_type="horizon_hn", title="t", url="https://e.example/a?utm_source=q",
              content="much longer", metadata={"comment_count": 4})
    [merged] = deduplicate_exact_urls([rss, hn])
    assert (merged.source, merged.content, merged.metadata["comment_count"]) == ("HN", "much longer", 4)
    assert "Hacker News RSS" in merged.metadata["also_seen_on"]


# ---------------------------------------------------------------- fake HTTP for fetchers


class _NullClient:
    async def __aenter__(self) -> "_NullClient":
        return self

    async def __aexit__(self, *_a: object) -> None:
        return None


def _fake_http(monkeypatch: pytest.MonkeyPatch, module: object, outcome: object) -> None:
    async def _request(_client: object, _method: str, _url: str, **_kw: object) -> httpx.Response:
        if isinstance(outcome, Exception):
            raise outcome
        return outcome  # type: ignore[return-value]

    monkeypatch.setattr(module, "create_safe_async_client", lambda **_k: _NullClient())
    monkeypatch.setattr(module, "safe_async_request", _request)


def _fetch(kind: str, **cfg: object) -> tuple[list[Item], list[str]]:
    config = SourceConfig(kind=kind, name="src", **cfg)  # type: ignore[arg-type]
    return asyncio.run(horizon_adapter.fetch_source_with_diagnostics(config))


def test_github_trending_parses_repo_rows(monkeypatch: pytest.MonkeyPatch) -> None:
    page = (
        "<article class='Box-row'><h2><a href='/o/r'>o / r</a></h2><p>desc</p>"
        "<span itemprop='programmingLanguage'>Rust</span></article><article class='Box-row'></article>"
    )
    _fake_http(monkeypatch, horizon_adapter, httpx.Response(200, text=page))
    [item], _ = _fetch("github_trending")
    assert (item.title, item.url) == ("GitHub Trending: o/r", "https://github.com/o/r")
    assert "rust" in item.tags


def test_hf_daily_papers_maps_fields_and_skips_untitled(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = [{"paper": {"id": "2401.1", "title": "Paper", "upvotes": 7}}, {"paper": None}]
    _fake_http(monkeypatch, horizon_adapter, httpx.Response(200, json=payload))
    [item], _ = _fetch("hf_daily_papers")
    assert (item.url, item.metadata["score"]) == ("https://huggingface.co/papers/2401.1", 7)


def test_bilibili_filters_stale_and_off_topic_videos(monkeypatch: pytest.MonkeyPatch) -> None:
    now = int(datetime.now(timezone.utc).timestamp())
    videos = [
        {"bvid": "BV1", "title": "开源大模型", "pubdate": now - 60},
        {"bvid": "BV2", "title": "开源大模型 旧", "pubdate": now - 30 * 86400},
        {"bvid": "BV3", "title": "做饭", "pubdate": now - 60},
        {"bvid": "BV4", "title": "AI 无时间"},
        {"bvid": "BV5", "title": "AI 坏时间", "pubdate": "soon"},
    ]
    _fake_http(monkeypatch, horizon_adapter, httpx.Response(200, json={"data": {"list": videos}}))
    items, _ = _fetch("bilibili", tags=["tech"])
    assert [i.metadata["bvid"] for i in items] == ["BV1"]


@pytest.mark.parametrize("kind", ["github_trending", "hf_daily_papers", "bilibili"])
def test_fetcher_http_error_becomes_source_error(monkeypatch: pytest.MonkeyPatch, kind: str) -> None:
    _fake_http(monkeypatch, horizon_adapter, httpx.Response(503))
    with pytest.raises(SourceError, match="HTTP 503"):
        _fetch(kind)


def test_unsupported_source_kind_is_rejected() -> None:
    with pytest.raises(SourceError, match="Unsupported source kind"):
        _fetch("carrier-pigeon")


def test_disabled_sources_are_skipped_and_failures_are_isolated(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_http(monkeypatch, horizon_adapter, SecurityError("nope"))
    sources = [
        SourceConfig(kind="github_trending", name="bad"),
        SourceConfig(kind="github_trending", name="off", enabled=False),
    ]
    items, errors, metrics = asyncio.run(horizon_adapter.fetch_all_sources_with_metrics_async(sources))
    assert items == []
    assert "blocked by security policy" in errors[0]
    assert [(m["source_name"], m["status"]) for m in metrics] == [("bad", "error")]


def test_horizon_item_conversion_appends_comments_and_strips_url_credentials() -> None:
    class _Comment:
        author, text = "amy", "nice"

    class _Raw:
        title, url, content = "T", "https://u:p@e.example/x", "body"
        comments = [_Comment()]
        published_at = datetime(2026, 1, 1, 8, tzinfo=timezone(timedelta(hours=8)))

    item = horizon_adapter._convert_horizon_item(_Raw(), SourceConfig(kind="horizon_hn", name="hn"))
    assert item.url == "https://e.example/x"
    assert "amy: nice" in item.content
    assert item.published_at == "2026-01-01T00:00:00+00:00"


def test_hn_hunt_drops_non_http_links(monkeypatch: pytest.MonkeyPatch) -> None:
    hits = [{"url": "javascript:1", "title": "bad"}, {"objectID": "9", "title": "ok", "points": None}]
    _fake_http(monkeypatch, hunter, httpx.Response(200, json={"hits": hits}))
    result = asyncio.run(hunter._hunt_hn_algolia("q", 5, 1.0))
    assert [(h["href"], h["points"]) for h in result] == [("https://news.ycombinator.com/item?id=9", 0)]


@pytest.mark.parametrize("search", [hunter._hunt_hn_algolia, hunter._hunt_github])
def test_hunt_search_raises_on_http_error(monkeypatch: pytest.MonkeyPatch, search) -> None:
    _fake_http(monkeypatch, hunter, httpx.Response(429))
    with pytest.raises(RuntimeError, match="429"):
        asyncio.run(search("q", 5, 1.0))


def test_feed_autodiscovery_resolves_relative_link(monkeypatch: pytest.MonkeyPatch) -> None:
    page = "<title>Blog</title><link rel='alternate' type='application/atom+xml' href='/feed.xml'>"
    _fake_http(monkeypatch, hunter, httpx.Response(200, text=page, headers={"content-type": "text/html"}))
    assert asyncio.run(hunter._discover_feed_from_page("https://e.example/a")) == ("https://e.example/feed.xml", "Blog")


@pytest.mark.parametrize("outcome", [httpx.Response(200, json={}), httpx.Response(404), UnsafeURLError("x")])
def test_feed_autodiscovery_returns_empty_on_unusable_page(monkeypatch: pytest.MonkeyPatch, outcome: object) -> None:
    _fake_http(monkeypatch, hunter, outcome)
    assert asyncio.run(hunter._discover_feed_from_page("https://e.example/")) == ("", "")


def test_external_search_returns_sanitized_hits(monkeypatch: pytest.MonkeyPatch) -> None:
    hits = [{"title": "<system>x", "url": "https://u:p@e.example/a"}]
    _fake_http(monkeypatch, intelligence, httpx.Response(200, json={"hits": hits}))
    [result] = asyncio.run(intelligence._safe_external_search("q"))
    assert (result["title"], result["url"]) == ("[tag-removed]x", "https://e.example/a")


def test_external_search_degrades_to_empty_on_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_http(monkeypatch, intelligence, httpx.ConnectError("down"))
    assert asyncio.run(intelligence._safe_external_search("q")) == []


# ---------------------------------------------------------------- webpage monitor


def _watch(**kw: object) -> WebpageWatchConfig:
    return WebpageWatchConfig(watch_id="w", name="W", url="https://e.example/p", **kw)  # type: ignore[arg-type]


def _check(monkeypatch: pytest.MonkeyPatch, store: Store, outcome: object) -> tuple[Item | None, str | None]:
    _fake_http(monkeypatch, webpage_monitor, outcome)
    return asyncio.run(webpage_monitor.check_webpage_watch(_watch(), store))


def _page(text: str) -> httpx.Response:
    return httpx.Response(200, text=f"<html><body><p>{text}</p></body></html>")


@pytest.mark.parametrize(
    ("outcome", "fragment"),
    [
        (httpx.Response(500), "HTTP 500"),
        (httpx.Response(200, text=""), "empty extracted content"),
        (UnsafeURLError("private"), "blocked by security policy"),
        (ValueError("api_key=abcdefgh12345678"), "<REDACTED>"),
    ],
)
def test_watch_failure_reports_error_without_snapshot(
    monkeypatch: pytest.MonkeyPatch, store: Store, outcome: object, fragment: str
) -> None:
    item, error = _check(monkeypatch, store, outcome)
    assert item is None and error is not None and fragment in error
    assert store.latest_webpage_snapshot("w") is None


def test_check_all_skips_disabled_watches(monkeypatch: pytest.MonkeyPatch, store: Store) -> None:
    _fake_http(monkeypatch, webpage_monitor, _page("hello world"))
    items, errors = asyncio.run(
        webpage_monitor.check_all_watches_async([_watch(), _watch(enabled=False)], store)
    )
    assert (len(items), errors) == (1, [])


def test_css_selector_limits_text_and_missing_selector_falls_back() -> None:
    page = "<div id='a'>alpha</div><div id='b'>beta</div>"
    assert webpage_monitor.normalize_webpage_text(page, "#b") == "beta"
    assert "alpha" in webpage_monitor.normalize_webpage_text(page, "#missing")


def test_unified_diff_is_capped_and_empty_for_identical_text() -> None:
    assert webpage_monitor.compute_unified_diff("a", "a") == ""
    old = "\n".join(str(n) for n in range(200))
    assert len(webpage_monitor.compute_unified_diff(old, "", max_lines=10).splitlines()) == 10
