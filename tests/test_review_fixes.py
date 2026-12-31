"""Regression tests for review findings: malformed LLM replies, DNS rebinding and ntfy token binding."""

from __future__ import annotations

import asyncio
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import httpx
import pytest

from argus import delivery, llm, pipeline, security
from argus.config import Settings, SourceConfig
from argus.delivery import DeliveryError, send_apprise_message_async, send_ntfy_message_async, validate_apprise_urls_async
from argus.models import DeliveryPolicy, Item
from argus.pipeline import Pipeline
from argus.store import Store

PUBLIC_IP = "93.184.216.34"
OLD, NEW = "https://old.example.com", "https://new.example.com"


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)  # secret files use relative data/ paths

    async def no_page_fetch(*_a, **_k):
        return None

    monkeypatch.setattr(Pipeline, "_enrich_thin_content_async", no_page_fetch)  # would go online for short items


def _pipeline(tmp_path, **delivery_fields) -> Pipeline:
    # Voice synthesis would call an online service.
    fields = {"obsidian_dir": str(tmp_path / "obs"), "ntfy_base_url": "", "voice_enabled": False, **delivery_fields}
    return Pipeline(
        Settings(
            db_path=tmp_path / "a.sqlite3",
            obsidian_dir=tmp_path / "obs",
            config_path=tmp_path / "cfg.json",
            delivery=DeliveryPolicy(**fields),
            aurelis_base_url="https://api.openai.com/v1",
            aurelis_api_key="test-key",
            llm_enabled=True,
            sources=[SourceConfig(kind="rss", name="s", url="https://e.example/f")],
            webpage_watches=[],
        )
    )


# ---------------------------------------------------------------- malformed LLM replies


def _reply(message: object = None, **choice: object) -> bytes:
    return json.dumps({"choices": [{"finish_reason": "stop", "message": message, **choice}]}).encode()


BAD_REPLIES = {
    "array": b"[1]",
    "string": b'"oops"',
    "null": b"null",
    "choices-object": b'{"choices": {"a": 1}}',
    "choices-string": b'{"choices": "abc"}',
    "message-string": _reply("hi"),
    "message-list": _reply([1]),
    "content-object": _reply({"content": {"a": 1}}),
    "deep-envelope": b"[" * 200_000,
    "deep-content": _reply({"content": "[" * 200_000}),
    "surrogate": _reply({"content": '{"chinese_title": "\\\\ud800\\\\ud800"}'}),
    "leaky-output": _reply({"content": '{"chinese_title": 5, "summary_zh": "MODEL-FRAGMENT"}'}),
}


@pytest.mark.parametrize("body", BAD_REPLIES.values(), ids=BAD_REPLIES.keys())
def test_malformed_llm_reply_never_loses_collected_items(tmp_path, monkeypatch, body):
    async def fetch(*_a, **_k):
        titles = ["Kubernetes scheduler rewrite", "Quantum chip benchmark"]  # distinct, so not merged as duplicates
        items = [Item(source="s", title=t, url=f"https://e.example/{t[0]}", content=f"{t} details") for t in titles]
        return items, [], []

    async def respond(*_a, **_k):
        return httpx.Response(200, content=body)

    monkeypatch.setattr(pipeline, "fetch_all_sources_with_metrics_async", fetch)
    monkeypatch.setattr(pipeline, "pre_score_item", lambda *_a, **_k: (7.0, []))
    monkeypatch.setattr(llm, "safe_async_request", respond)
    pipe = _pipeline(tmp_path)
    report = asyncio.run(pipe.collect_async())
    stored = pipe.store.all_items()
    assert len(stored) == report.new_items == 2
    assert sum(e.startswith("llm(") for e in report.errors) == 2
    text = json.dumps([i.analysis for i in stored], ensure_ascii=False) + "".join(report.errors)
    assert "MODEL-FRAGMENT" not in text
    assert "input_value" not in text


def test_fallback_reason_stores_only_the_error_category(tmp_path, monkeypatch):
    async def fetch(*_a, **_k):
        return [Item(source="s", title="Claude release", url="https://e.example/a", content="body")], [], []

    def fail(*_a, **_k):
        raise llm.LLMError("backend said password=hunter2hunter2 and MODEL-FRAGMENT")

    monkeypatch.setattr(pipeline, "fetch_all_sources_with_metrics_async", fetch)
    monkeypatch.setattr(pipeline, "pre_score_item", lambda *_a, **_k: (7.0, []))
    pipe = _pipeline(tmp_path)
    monkeypatch.setattr(pipe.llm, "analyze_item", fail)
    asyncio.run(pipe.collect_async())
    [item] = pipe.store.all_items()
    stored = json.dumps(item.analysis, ensure_ascii=False)
    assert "backend_error" in stored
    assert "hunter2" not in stored and "MODEL-FRAGMENT" not in stored


# ---------------------------------------------------------------- Apprise targets


class _Stub:
    """Loopback HTTP server recording requests."""

    def __init__(self, status: int = 200) -> None:
        self.hits: list[tuple[str, dict, dict]] = []
        self.status = status
        self.failing_target = ""
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                stub.hits.append((self.path, dict(self.headers), json.loads(raw)))
                target = stub.hits[-1][2].get("topic") or stub.hits[-1][2].get("device_key")
                self.send_response(500 if target and target == stub.failing_target else stub.status)
                if stub.status in {302, 307}:
                    self.send_header("Location", "/internal")
                self.end_headers()

            def log_message(self, *_args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def stub():
    server = _Stub()
    yield server
    server.close()


def _apprise_policy(tmp_path, *lines: str) -> DeliveryPolicy:
    path = security.write_secret_file_0600(tmp_path / "apprise.urls", "\n".join(lines))
    return DeliveryPolicy(apprise_urls_file=str(path), ntfy_base_url="")


@pytest.mark.parametrize("public_answers", [1, 2, 3])
@pytest.mark.parametrize("line", ["json://rebind.test:{p}/x", "ntfy://rebind.test:{p}/t", "gotify://rebind.test:{p}/tok"])
def test_apprise_http_targets_cannot_be_rebound_to_loopback(tmp_path, monkeypatch, stub, line, public_answers):
    real = socket.getaddrinfo
    lookups: list[str] = []

    def rebinding(host, port, *a, **k):
        if host != "rebind.test":
            return real(host, port, *a, **k)
        lookups.append(host)
        # Public for the first lookups, loopback for every later one.
        ip = PUBLIC_IP if len(lookups) <= public_answers else "127.0.0.1"
        return real(ip, port, *a, **k)

    dialed: list[str] = []

    async def dial(_self, request):
        dialed.append(request.url.host)  # recorded instead of leaving the machine
        raise httpx.ConnectError("offline test")

    monkeypatch.setattr(socket, "getaddrinfo", rebinding)
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", dial)
    # Validation, the request check and the transport each resolve, so the third answer is the one dialed.
    with pytest.raises(DeliveryError):
        asyncio.run(send_apprise_message_async(_apprise_policy(tmp_path, line.format(p=stub.port)), {"title": "t", "body": "b"}))
    assert stub.hits == []
    assert dialed == ([PUBLIC_IP] if public_answers == 3 else [])


@pytest.mark.parametrize(
    ("line", "path", "header", "body"),
    [
        ("json://127.0.0.1:{p}/x", "/x", None, {"title": "T", "message": "B", "type": "info"}),
        ("ntfy://127.0.0.1:{p}/topic?token=tk_1", "/", ("Authorization", "Bearer tk_1"), {"topic": "topic", "title": "T", "message": "B"}),
        ("gotify://127.0.0.1:{p}/pre/tok", "/pre/message", ("X-Gotify-Key", "tok"), {"title": "T", "message": "B"}),
    ],
)
def test_apprise_http_targets_use_the_expected_protocol(tmp_path, stub, line, path, header, body):
    policy = _apprise_policy(tmp_path, line.format(p=stub.port))
    allow = {("127.0.0.1", stub.port)}
    asyncio.run(send_apprise_message_async(policy, {"title": "T", "body": "B"}, allow_localhost_ports=allow))
    [(got_path, headers, got)] = stub.hits
    assert got_path == path
    assert body.items() <= got.items()
    assert header is None or headers[header[0]] == header[1]


def test_apprise_http_target_does_not_follow_redirect(tmp_path):
    server = _Stub(status=307)
    try:
        policy = _apprise_policy(tmp_path, f"json://127.0.0.1:{server.port}/start")
        with pytest.raises(DeliveryError):
            asyncio.run(send_apprise_message_async(policy, {}, allow_localhost_ports={("127.0.0.1", server.port)}))
        assert [h[0] for h in server.hits] == ["/start"]
    finally:
        server.close()


INTERNAL = [
    "bark://10.0.0.5/key",
    "bark://localhost/key",
    "mailto://u:p@example.com?smtp=10.0.0.5",
    "mailtos://u:p@example.com?smtp=localhost",
    "mailto://u:p@example.com?smtp=%31%30.0.0.5",
    "mailto://u:p@127.0.0.1/?from=a@example.com&to=b@example.com",
    "discord://123456789012345678/abcdefghijklmnopqrstuvwxyz?template=http://10.0.0.5/x",
    "discord://123456789012345678/abcdefghijklmnopqrstuvwxyz?a=1;template=http://10.0.0.5/x",
]


@pytest.mark.parametrize("line", INTERNAL)
def test_apprise_internal_hosts_are_rejected(line):
    with pytest.raises((ValueError, security.SecurityError)):
        asyncio.run(validate_apprise_urls_async([line]))


@pytest.mark.parametrize("line", ["bark://rebind.test/key", "mailto://u:p@example.com?smtp=rebind.test"])
def test_apprise_names_resolving_to_internal_hosts_are_rejected(monkeypatch, line):
    infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.9", 0))]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_a, **_k: infos)
    with pytest.raises(security.UnsafeURLError):
        asyncio.run(validate_apprise_urls_async([line]))


def test_unsupported_apprise_option_is_an_explicit_error():
    with pytest.raises(ValueError, match="verify"):
        asyncio.run(validate_apprise_urls_async(["jsons://h.example.com/x?verify=no"]))


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("mailto://u:p@example.com?smtp=mx.example.com", PUBLIC_IP),
        ("mailtos://u:p@example.com?smtp=mx.example.com&verify=no", PUBLIC_IP),
        ("mailtos://u:p@example.com?smtp=mx.example.com", "mx.example.com"),  # TLS verifies the name
    ],
)
def test_smtp_without_verified_tls_connects_to_the_checked_address(tmp_path, monkeypatch, line, expected):
    import apprise

    seen: list[str] = []
    monkeypatch.setattr(
        security, "resolve_and_validate_host_sync", lambda h, p, **_k: security.ResolvedDestination(h, p, [PUBLIC_IP])
    )
    monkeypatch.setattr(apprise.Apprise, "notify", lambda self, **_k: bool(seen.extend(s.smtp_host for s in self) or True))
    asyncio.run(send_apprise_message_async(_apprise_policy(tmp_path, line), {"title": "t", "body": "b"}))
    assert seen == [expected]


# ---------------------------------------------------------------- ntfy token binding


@pytest.fixture
def ntfy_requests(monkeypatch):
    seen: list[tuple[str, str]] = []

    async def capture(_client, _method, url, *, headers, **_k):
        seen.append((url, headers.get("Authorization", "")))
        return httpx.Response(200 if headers.get("Authorization") else 403)

    async def public(host, port, **_k):
        return security.ResolvedDestination(host, port, [PUBLIC_IP])

    monkeypatch.setattr(delivery, "safe_async_request", capture)
    monkeypatch.setattr(pipeline, "resolve_and_validate_host", public)
    return seen


def _send(pipe: Pipeline) -> None:
    asyncio.run(send_ntfy_message_async(pipe.settings.delivery, {"title": "t", "body": "b"}))


def test_ntfy_token_stays_with_its_origin_until_entered_again(tmp_path, ntfy_requests):
    security.write_secret_file_0600("data/secrets/ntfy.auth", "tk_old")
    pipe = _pipeline(tmp_path, ntfy_base_url=OLD)
    _send(pipe)
    ops = asyncio.run(pipe.update_delivery_settings_async(policy_updates={"ntfy_base_url": NEW}))
    assert "令牌" in ops["channels"]["ntfy"]["auth_hint"]
    with pytest.raises(DeliveryError, match="重新填写"):
        _send(pipe)
    # The binding survives a restart.
    reloaded = Settings.load(tmp_path / "cfg.json", load_secrets=False, create_dirs=False)
    with pytest.raises(DeliveryError, match="重新填写"):
        asyncio.run(send_ntfy_message_async(reloaded.delivery, {"title": "t", "body": "b"}))
    ops = asyncio.run(pipe.update_delivery_settings_async(ntfy_auth="tk_new"))
    assert ops["channels"]["ntfy"]["auth_hint"] == ""
    _send(pipe)
    assert ntfy_requests == [(OLD, "Bearer tk_old"), (NEW, ""), (NEW, ""), (NEW, "Bearer tk_new")]
    assert "tk_new" not in (tmp_path / "cfg.json").read_text(encoding="utf-8") + json.dumps(ops)


@pytest.mark.parametrize("changed", ["http://old.example.com", "https://old.example.com:8443"])
def test_ntfy_token_binding_includes_scheme_and_port(tmp_path, ntfy_requests, changed):
    security.write_secret_file_0600("data/secrets/ntfy.auth", "tk_old")
    pipe = _pipeline(tmp_path, ntfy_base_url=OLD)
    asyncio.run(pipe.update_delivery_settings_async(policy_updates={"ntfy_base_url": changed}))
    with pytest.raises(DeliveryError):
        _send(pipe)
    assert ntfy_requests == [(changed, "")]


def test_ntfy_path_change_and_return_to_old_host_keep_the_token(tmp_path, ntfy_requests):
    security.write_secret_file_0600("data/secrets/ntfy.auth", "tk_old")
    pipe = _pipeline(tmp_path, ntfy_base_url=OLD)
    for url in (OLD + "/sub", "", NEW, OLD):
        asyncio.run(pipe.update_delivery_settings_async(policy_updates={"ntfy_base_url": url}))
    _send(pipe)
    assert ntfy_requests == [(OLD, "Bearer tk_old")]


def test_ntfy_token_binding_with_environment_configuration(tmp_path, monkeypatch, ntfy_requests):
    # Env-only setup: an unbound token belongs to the address ARGUS started with.
    token = security.write_secret_file_0600(tmp_path / "env.auth", "tk_env")
    (tmp_path / "cfg.json").write_text("{}", encoding="utf-8")
    monkeypatch.setenv("ARGUS_NTFY_AUTH_FILE", str(token))
    monkeypatch.setenv("ARGUS_NTFY_BASE_URL", OLD)

    def load() -> DeliveryPolicy:
        return Settings.load(tmp_path / "cfg.json", load_secrets=False, create_dirs=False).delivery

    asyncio.run(send_ntfy_message_async(load(), {"title": "t"}))
    pipe = _pipeline(tmp_path, ntfy_base_url=OLD, ntfy_auth_file=str(token))
    asyncio.run(pipe.update_delivery_settings_async(policy_updates={"p1_threshold": 6.0}))  # records the binding
    monkeypatch.setenv("ARGUS_NTFY_BASE_URL", NEW)
    with pytest.raises(DeliveryError, match="重新填写"):
        asyncio.run(send_ntfy_message_async(load(), {"title": "t"}))
    assert ntfy_requests == [(OLD, "Bearer tk_env"), (NEW, "")]


@pytest.mark.parametrize("value", ["tk_a\nX-Evil: 1", "tk_\x00a"])
def test_ntfy_token_with_control_characters_is_rejected(tmp_path, value):
    pipe = _pipeline(tmp_path, ntfy_base_url="http://127.0.0.1:18521")
    with pytest.raises(ValueError) as err:
        asyncio.run(pipe.update_delivery_settings_async(ntfy_auth=value))
    assert "tk_" not in str(err.value)


def test_wrong_ntfy_auth_type_is_not_echoed(tmp_path):
    from fastapi.testclient import TestClient

    from argus.web import create_app

    (tmp_path / "cfg.json").write_text(
        json.dumps({"db_path": str(tmp_path / "a.sqlite3"), "llm_enabled": False, "sources": [], "webpage_watches": []})
    )
    client = TestClient(create_app(str(tmp_path / "cfg.json")), base_url="http://127.0.0.1")
    for field in ("ntfy_auth", "webhook_url", "apprise_urls_text"):
        resp = client.post("/api/delivery/settings", json={field: ["tk_SECRET"]}, headers={"X-ARGUS-CSRF": "1"})
        assert resp.status_code == 422
        assert field in resp.text and "tk_SECRET" not in resp.text


# ---------------------------------------------------------------- Apprise lines are independent


def _dispatch(store, policy, port):
    dispatcher = delivery.OutboxDispatcher(store, policy, allow_localhost_webhook_ports={("127.0.0.1", port)})
    with store.connection() as db:  # make a waiting retry due now
        db.execute("UPDATE delivery_outbox SET next_attempt_at='2000-01-01T00:00:00+00:00' WHERE status='retry_wait'")
    return dispatcher.flush()


def _queued(tmp_path, *lines: str):
    policy = _apprise_policy(tmp_path, *lines).model_copy(update={"quiet_hours_start": "00:00", "quiet_hours_end": "00:00"})
    store = Store(tmp_path / "outbox.sqlite3")
    store.enqueue_outbox(idempotency_key="k", channel="apprise", priority_tier="P0", payload={"title": "T", "body": "B"}, max_attempts=3)
    return store, policy


@pytest.mark.parametrize("bad", ["wxwork://SECRETKEY", "bark://10.0.0.5/SECRETKEY", "mailto://u:SECRETKEY@example.com?smtp=127.0.0.1", "SECRETKEY"])
def test_bad_line_is_reported_while_good_line_is_delivered_once(tmp_path, stub, bad):
    store, policy = _queued(tmp_path, "# phone", bad, f"json://127.0.0.1:{stub.port}/good")
    for _ in range(4):
        stats = _dispatch(store, policy, stub.port)
        assert stats.sent == 0
    [row] = store.list_outbox()
    assert row["status"] == "dead_letter"
    assert "第 2 行" in row["last_error"] and "第 3 行" not in row["last_error"]
    assert "SECRETKEY" not in json.dumps(row)
    assert [h[0] for h in stub.hits] == ["/good"]
    assert store.count_sent_pushes_since("2000-01-01") == 1  # the delivered push still counts for rate limits


def test_only_unloadable_lines_is_a_failure(tmp_path):
    policy = _apprise_policy(tmp_path, "wxwork://key")
    [result] = asyncio.run(delivery.send_test_notification_async(policy))
    assert result["ok"] is False
    assert "第 1 行" in result["detail"]
    store, policy = _queued(tmp_path, "wxwork://key")
    assert _dispatch(store, policy, 1).sent == 0


def test_failed_line_is_retried_without_repeating_the_delivered_one(tmp_path, stub):
    down = _Stub(status=500)
    try:
        store, policy = _queued(tmp_path, f"json://127.0.0.1:{stub.port}/a", f"json://127.0.0.1:{down.port}/b")
        allow = {("127.0.0.1", stub.port), ("127.0.0.1", down.port)}
        dispatcher = delivery.OutboxDispatcher(store, policy, allow_localhost_webhook_ports=allow)
        assert dispatcher.flush().retried == 1
        down.status = 200
        with store.connection() as db:
            db.execute("UPDATE delivery_outbox SET next_attempt_at='2000-01-01T00:00:00+00:00'")
        assert dispatcher.flush().sent == 1
        assert [h[0] for h in stub.hits] == ["/a"]
        assert [h[0] for h in down.hits] == ["/b", "/b"]
    finally:
        down.close()


@pytest.mark.parametrize(
    ("line", "field"),
    [("bark://127.0.0.1:{p}/1001/1002", "device_key"), ("tgram://123456789:abcdefghijklmnopqrstuvwxyz012345678/1001/1002", "chat_id")],
)
def test_line_with_several_recipients_is_retried_after_an_outage(tmp_path, monkeypatch, stub, line, field):
    import requests
    from apprise.plugins.telegram import NotifyTelegram

    monkeypatch.setattr(NotifyTelegram, "notify_url", f"http://127.0.0.1:{stub.port}/bot")
    store, policy = _queued(tmp_path, f"json://127.0.0.1:{stub.port}/good", line.format(p=stub.port))

    def offline(*_args, **_kwargs):
        raise requests.ConnectionError("network down")

    with monkeypatch.context() as outage:
        outage.setattr(requests.adapters.HTTPAdapter, "send", offline)
        assert _dispatch(store, policy, stub.port).retried == 1
    assert [h[0] for h in stub.hits] == ["/good"]
    assert _dispatch(store, policy, stub.port).sent == 1
    assert [h[0] for h in stub.hits].count("/good") == 1
    assert sorted(str(body[field]) for _, _, body in stub.hits if field in body) == ["1001", "1002"]


def test_ntfy_topics_already_delivered_are_not_repeated(tmp_path, stub):
    stub.failing_target = "one"
    store, policy = _queued(tmp_path, f"ntfy://127.0.0.1:{stub.port}/one/two")
    for _ in range(4):
        assert _dispatch(store, policy, stub.port).sent == 0
    assert store.list_outbox()[0]["status"] == "dead_letter"
    assert [body["topic"] for _, _, body in stub.hits] == ["one", "two", "one", "one"]


@pytest.mark.parametrize("url", ["json://h.example.com:SECRETKEY/x", "ntfy://[SECRETKEY]/x", "gotify://h.example.com:SECRETKEY/x", "bark://h.example.com:SECRETKEY/x"])
def test_malformed_apprise_address_is_not_quoted_in_errors(tmp_path, url):
    store, policy = _queued(tmp_path, url)
    _dispatch(store, policy, 1)
    errors = [store.list_outbox()[0]["last_error"], *delivery.channel_status_summary(policy)["apprise"]["errors"]]
    with pytest.raises(ValueError) as saved:
        asyncio.run(validate_apprise_urls_async([url]))
    errors.append(str(saved.value))
    assert len(errors) == 3
    assert all("第 1 行" in e and "secretkey" not in e.lower() for e in errors)


BARK = [
    "key?sound=bell&level=t&volume=5&call=yes&archive=yes&badge=2&group=g&subtitle=s&click=https://e.example",
    "key1/key2?format=markdown&ttl=60&id=x&icon=https://e.example/i.png",
    "key",
]


@pytest.mark.parametrize("auth", ["", "user:pass@"])
@pytest.mark.parametrize("rest", BARK)
def test_bark_is_delivered_exactly_as_apprise_sends_it(tmp_path, stub, rest, auth):
    import apprise

    url = f"bark://{auth}127.0.0.1:{stub.port}/{rest}"
    native = apprise.Apprise()
    assert native.add([url]) and native.notify(title="T", body="B")
    expected, stub.hits[:] = [(p, h.get("Authorization"), b) for p, h, b in stub.hits], []
    policy = _apprise_policy(tmp_path, url)
    asyncio.run(send_apprise_message_async(policy, {"title": "T", "body": "B"}, allow_localhost_ports={("127.0.0.1", stub.port)}))
    assert [(p, h.get("Authorization"), b) for p, h, b in stub.hits] == expected != []


def test_bark_encryption_key_is_honoured(tmp_path, stub):
    pytest.importorskip("cryptography")
    policy = _apprise_policy(tmp_path, f"bark://127.0.0.1:{stub.port}/key?key=0123456789abcdef")
    asyncio.run(send_apprise_message_async(policy, {"title": "T", "body": "PLAIN"}, allow_localhost_ports={("127.0.0.1", stub.port)}))
    [(_, _, body)] = stub.hits
    assert "ciphertext" in body and "PLAIN" not in json.dumps(body)


def test_settings_page_names_the_bad_lines_of_an_older_config(tmp_path, caplog):
    lines = ["feishu://token", "wxwork://SECRETKEY", "bark://192.168.1.5/SECRETKEY", "tgram://a, feishu://other"]
    pipe = _pipeline(tmp_path, apprise_urls_file=str(security.write_secret_file_0600(tmp_path / "old", "\n".join(lines))))
    errors = pipe.ops_status()["channels"]["apprise"]["errors"]
    assert [e.split(":")[0] for e in errors] == ["第 2 行 wxwork", "第 3 行 bark", "第 4 行 tgram"]
    assert "SECRETKEY" not in "".join(errors) + caplog.text
