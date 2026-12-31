"""Regression tests for delivery-settings save and deterministic-fallback crashes.

Only the DNS lookup is replaced, so the real function signatures stay under test.
"""

from __future__ import annotations

import asyncio
import socket

import pytest

from argus import security
from argus.config import Settings
from argus.delivery import (
    _load_apprise,
    ntfy_display_url,
    resolve_webhook_url,
    validate_apprise_urls_async,
)
from argus.llm import AurelisClient
from argus.models import DeliveryPolicy, Item
from argus.pipeline import Pipeline


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))  # never touch the operator's real key file


@pytest.fixture
def fake_dns(monkeypatch):
    calls: list[tuple[str, int]] = []

    def resolve(hostname, port, **_kwargs):
        calls.append((hostname, port))
        return security.ResolvedDestination(hostname=hostname, port=port, ips=["93.184.216.34"])

    monkeypatch.setattr(security, "resolve_and_validate_host_sync", resolve)
    return calls


def _pipeline(tmp_path, monkeypatch, *, ntfy_base_url="", **kwargs) -> Pipeline:
    monkeypatch.chdir(tmp_path)  # secret files use relative data/ paths
    settings = Settings(
        db_path=tmp_path / "a.sqlite3",
        obsidian_dir=tmp_path / "obs",
        config_path=tmp_path / "cfg.json",
        delivery=DeliveryPolicy(obsidian_dir=str(tmp_path / "obs"), ntfy_base_url=ntfy_base_url),
        llm_enabled=False,
        sources=[],
        webpage_watches=[],
    )
    return Pipeline(settings, **kwargs)


def _save(pipe: Pipeline, **updates):
    return asyncio.run(pipe.update_delivery_settings_async(policy_updates=updates))


def test_save_public_ntfy_and_webhook(tmp_path, monkeypatch, fake_dns):
    pipe = _pipeline(tmp_path, monkeypatch)
    _save(pipe, ntfy_base_url="https://push.example.com", webhook_url="https://hooks.example.com/x")
    assert pipe.settings.delivery.ntfy_base_url == "https://push.example.com"
    assert ("push.example.com", 443) in fake_dns
    assert ("hooks.example.com", 443) in fake_dns


def test_save_loopback_ntfy_skips_public_dns_check(tmp_path, monkeypatch, fake_dns):
    pipe = _pipeline(tmp_path, monkeypatch)
    _save(pipe, ntfy_base_url="http://127.0.0.1:18521")
    assert pipe.settings.delivery.ntfy_base_url == "http://127.0.0.1:18521"
    assert fake_dns == []


@pytest.mark.parametrize("configured", ["https://push.example.com/ntfy", "http://ntfy:80"])
def test_resubmitting_redacted_ntfy_url_keeps_real_value(tmp_path, monkeypatch, fake_dns, configured):
    pipe = _pipeline(tmp_path, monkeypatch, ntfy_base_url=configured)
    _save(pipe, ntfy_base_url=ntfy_display_url(configured), p1_threshold=7.0)
    assert pipe.settings.delivery.ntfy_base_url == configured
    assert pipe.settings.delivery.p1_threshold == 7.0
    assert fake_dns == []  # unchanged address is not re-validated
    assert configured in (tmp_path / "cfg.json").read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "configured",
    ["https://push.example.com/ntfy", "https://push.example.com/?k=v", "https://u:p@push.example.com"],
)
def test_removing_only_the_hidden_part_of_ntfy_url_takes_effect(tmp_path, monkeypatch, fake_dns, configured):
    pipe = _pipeline(tmp_path, monkeypatch, ntfy_base_url=configured)
    result = _save(pipe, ntfy_base_url="https://push.example.com")
    assert pipe.settings.delivery.ntfy_base_url == "https://push.example.com"
    assert result["delivery_policy"]["ntfy_base_url"] == "https://push.example.com"
    assert configured not in (tmp_path / "cfg.json").read_text(encoding="utf-8")
    assert fake_dns == [("push.example.com", 443)]


def test_ntfy_display_masks_hidden_part_without_leaking_it():
    assert ntfy_display_url("https://u:p@push.example.com:8443/s3cret?k=v") == "https://push.example.com:8443/***"
    assert ntfy_display_url("https://push.example.com/") == "https://push.example.com"
    assert ntfy_display_url("http://[2606:4700::1111]:80") == "http://[2606:4700::1111]:80"


def test_masked_ntfy_url_with_edited_host_is_rejected(tmp_path, monkeypatch, fake_dns):
    pipe = _pipeline(tmp_path, monkeypatch, ntfy_base_url="https://push.example.com/ntfy")
    with pytest.raises(ValueError, match="完整地址"):
        _save(pipe, ntfy_base_url="https://new.example.com/***")
    assert pipe.settings.delivery.ntfy_base_url == "https://push.example.com/ntfy"


def test_webhook_path_can_be_removed(tmp_path, monkeypatch, fake_dns):
    pipe = _pipeline(tmp_path, monkeypatch)
    _save(pipe, webhook_url="https://hooks.example.com/x")
    _save(pipe, webhook_url="https://hooks.example.com")
    assert resolve_webhook_url(pipe.settings.delivery) == "https://hooks.example.com"


@pytest.mark.parametrize("line", ["pushover://user@token", "wxwork://key", "tgram://bad"])
def test_apprise_url_that_cannot_be_loaded_is_not_saved(tmp_path, monkeypatch, line):
    pipe = _pipeline(tmp_path, monkeypatch)
    with pytest.raises(ValueError, match="第 2 行"):
        asyncio.run(pipe.update_delivery_settings_async(apprise_urls_text=f"feishu://token\n{line}"))
    assert not (tmp_path / "data/secrets/apprise.urls").exists()


@pytest.mark.parametrize("sep", [" ", ", ", ";"])
def test_second_apprise_url_on_one_line_cannot_skip_host_check(fake_dns, sep):
    with pytest.raises(security.UnsafeURLError, match="10.0.0.5"):
        asyncio.run(validate_apprise_urls_async([f"json://h.example.com/a{sep}json://10.0.0.5/b"]))


def test_ntfy_url_can_still_be_changed_and_cleared(tmp_path, monkeypatch, fake_dns):
    pipe = _pipeline(tmp_path, monkeypatch, ntfy_base_url="https://old.example.com/ntfy")
    _save(pipe, ntfy_base_url="https://new.example.com/ntfy")
    assert pipe.settings.delivery.ntfy_base_url == "https://new.example.com/ntfy"
    _save(pipe, ntfy_base_url="")
    assert pipe.settings.delivery.ntfy_base_url == ""


@pytest.mark.parametrize("url", ["http://10.0.0.5/x", "http://localhost:9/x"])
def test_private_webhook_still_rejected(tmp_path, monkeypatch, fake_dns, url):
    pipe = _pipeline(tmp_path, monkeypatch)
    with pytest.raises(security.SecurityError):
        _save(pipe, webhook_url=url)


@pytest.mark.parametrize(
    "url",
    ["http://10.0.0.5", "http://[::1]:80", "http://169.254.169.254", "http://127.0.0.2:18521", "http://localhost.:18521"],
)
def test_ntfy_loopback_exception_covers_only_127_0_0_1_and_localhost(tmp_path, monkeypatch, fake_dns, url):
    pipe = _pipeline(tmp_path, monkeypatch)
    with pytest.raises(security.SecurityError):
        _save(pipe, ntfy_base_url=url)
    assert pipe.settings.delivery.ntfy_base_url == ""


@pytest.mark.parametrize("channel", ["ntfy", "webhook", "apprise"])
@pytest.mark.parametrize("ips", [["10.0.0.5"], ["127.0.0.1"], ["93.184.216.34", "169.254.169.254"]])
def test_host_resolving_to_private_address_is_rejected(tmp_path, monkeypatch, channel, ips):
    # Only the system resolver is replaced: the real validation decides.
    infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0)) for ip in ips]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_a, **_k: infos)
    pipe = _pipeline(tmp_path, monkeypatch)
    request = {
        "ntfy": {"policy_updates": {"ntfy_base_url": "https://rebind.example.com"}},
        "webhook": {"policy_updates": {"webhook_url": "https://rebind.example.com/x"}},
        "apprise": {"apprise_urls_text": "jsons://rebind.example.com/x"},
    }[channel]
    with pytest.raises(security.UnsafeURLError, match="non-public"):
        asyncio.run(pipe.update_delivery_settings_async(**request))
    assert pipe.settings.delivery.ntfy_base_url == ""
    assert not (tmp_path / "data").exists()  # no secret file was written


def test_allowlisted_local_webhook_is_saved(tmp_path, monkeypatch, fake_dns):
    pipe = _pipeline(tmp_path, monkeypatch, allow_localhost_webhook_ports={("127.0.0.1", 9999)})
    _save(pipe, webhook_url="http://127.0.0.1:9999/hook")
    assert fake_dns == []


def test_apprise_http_scheme_validates(fake_dns):
    urls = asyncio.run(validate_apprise_urls_async(["json://hooks.example.com/path"]))
    assert urls == ["json://hooks.example.com/path"]
    assert fake_dns == [("hooks.example.com", 80)]


@pytest.mark.parametrize("lang", ["zh-CN", "en"])
def test_fallback_survives_very_long_reason(lang):
    item = Item(source="s", title="Normal title", url="https://e.example/a")
    analysis = AurelisClient.fallback_analysis(item, reason="x" * 20_000, lang=lang)
    assert analysis.analysis_mode == "fallback"
    assert len(analysis.model_judgment) <= 1600


@pytest.mark.parametrize("lang", ["zh-CN", "en"])
@pytest.mark.parametrize("title", ["", "   ", "A", "新"])
def test_fallback_survives_missing_or_one_char_title(lang, title):
    item = Item(source="s", title=title, url="https://e.example/a")
    analysis = AurelisClient.fallback_analysis(item, lang=lang)
    assert analysis.chinese_title == "https://e.example/a"


def test_fallback_keeps_normal_title_and_short_reason():
    item = Item(source="s", title="OK", url="https://e.example/a")
    analysis = AurelisClient.fallback_analysis(item, reason="budget exhausted")
    assert analysis.chinese_title == "OK"
    assert "budget exhausted" in analysis.model_judgment


@pytest.mark.parametrize("lang", ["zh-CN", "en"])
def test_fallback_bounds_every_external_field(lang):
    item = Item(source="s" * 900, title="", url="x", tags=["t" * 900], published_at="p" * 900)
    analysis = AurelisClient.fallback_analysis(item, lang=lang)
    assert analysis.chinese_title == "(untitled)"
    assert all(len(t) <= 80 for t in analysis.topic_tags)


def test_invalid_port_in_configured_address_can_be_replaced(tmp_path, monkeypatch, fake_dns):
    pipe = _pipeline(tmp_path, monkeypatch, ntfy_base_url="http://h.example:99999")
    _save(pipe, ntfy_base_url="https://new.example.com")
    assert pipe.settings.delivery.ntfy_base_url == "https://new.example.com"


@pytest.mark.parametrize("url", ["json://h.example.com/p?redirect=yes", "ntfys://h.example.com/t?Redirect=1"])
def test_apprise_redirect_option_rejected(fake_dns, url):
    with pytest.raises(ValueError, match="(?i)redirect"):
        asyncio.run(validate_apprise_urls_async([url]))


def test_apprise_loader_disables_redirects():
    urls = ["feishu://token", "feishu://token?redirect=yes", "feishu://token?a=1;redirect=yes"]
    assert [_load_apprise(url)[0].redirects for url in urls] == [False, False, False]
