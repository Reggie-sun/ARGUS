"""`argus sources`: per-source collection health on the command line."""

from __future__ import annotations

import io
import json
import os
import sys

import pytest

from argus.cli import main
from argus.store import Store

NAMES = ["Healthy Feed", "Broken Feed", "Leaky", "源 ⚠"]


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))  # never touch the operator's real key file
    for name in [k for k in os.environ if k.startswith(("ARGUS_", "AURELIS_", "OPENAI_"))]:
        monkeypatch.delenv(name)
    config = tmp_path / "cfg.json"
    db = tmp_path / "a.sqlite3"
    feeds = [{"kind": "rss", "name": n, "url": f"https://e.example/{i}"} for i, n in enumerate(NAMES)]
    config.write_text(
        json.dumps({"db_path": str(db), "llm_enabled": False, "sources": feeds, "webpage_watches": []}),
        encoding="utf-8",
    )
    return config, Store(db)


def _run(config, capsys, *args):
    code = main(["--config", str(config), "sources", *args])
    return code, capsys.readouterr().out


def _seed(store: Store) -> None:
    store.record_source_health("Healthy Feed", "rss", status="ok", fetched=3)
    for _ in range(3):
        store.record_source_health("Broken Feed", "rss", status="error", error="HTTP 500\n\x1b[31mboom")


def test_empty_database(env, capsys):
    config, _ = env
    code, out = _run(config, capsys, "--check", "1")
    assert code == 0
    assert "No source runs recorded yet" in out


def test_table_lists_failing_first_and_strips_control_characters(env, capsys):
    config, store = env
    _seed(store)
    code, out = _run(config, capsys)
    assert code == 0
    assert out.index("Broken Feed") < out.index("Healthy Feed")
    assert "! HTTP 500 [31mboom" in out
    assert "\x1b" not in out
    assert "never" in out


def test_failing_filter_and_json(env, capsys):
    config, store = env
    _seed(store)
    code, out = _run(config, capsys, "--failing", "--json")
    rows = json.loads(out)
    assert code == 0
    assert [r["source_name"] for r in rows] == ["Broken Feed"]
    assert rows[0]["consecutive_failures"] == 3
    assert rows[0]["success_rate"] == 0.0


def test_no_failing_sources_message(env, capsys):
    config, store = env
    store.record_source_health("Healthy Feed", "rss", status="ok", fetched=1)
    code, out = _run(config, capsys, "--failing")
    assert code == 0
    assert out.strip() == "No failing sources."


@pytest.mark.parametrize(("threshold", "expected"), [("2", 3), ("3", 3), ("4", 0)])
def test_check_exit_code(env, capsys, threshold, expected):
    config, store = env
    _seed(store)
    code, _ = _run(config, capsys, "--check", threshold)
    assert code == expected


def test_check_rejects_non_positive(env):
    config, _ = env
    with pytest.raises(SystemExit):
        main(["--config", str(config), "sources", "--check", "0"])


def test_secrets_in_errors_are_redacted(env, capsys):
    config, store = env
    store.record_source_health("Leaky", "rss", status="error", error="401 Bearer abcdefghijklmnop123456")
    _, out = _run(config, capsys, "--json")
    assert "abcdefghijklmnop123456" not in out


def test_inactive_source_is_marked_and_does_not_trip_check(env, capsys):
    config, store = env
    store.record_source_health("Removed Feed", "rss", status="error", error="gone")
    code, out = _run(config, capsys, "--check", "1")
    assert code == 0
    assert "Removed Feed (inactive)" in out


def test_control_byte_cannot_bypass_redaction(env, capsys):
    config, store = env
    store.record_source_health("Leaky", "rss", status="error", error="401 Bearer\x00 abcdefghijklmnop123456")
    _, out = _run(config, capsys)
    assert "abcdefghijklmnop123456" not in out


@pytest.mark.parametrize("args", [[], ["--json"]])
def test_limited_terminal_encoding_keeps_check_exit_code(env, monkeypatch, args):
    config, store = env
    store.record_source_health("源 ⚠", "rss", status="error", error="超时")
    buffer = io.BytesIO()
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(buffer, encoding="cp1252"))
    assert main(["--config", str(config), "sources", "--check", "1", *args]) == 3
    sys.stdout.flush()
    if args:
        assert json.loads(buffer.getvalue())[0]["source_name"] == "源 ⚠"


def test_over_long_source_name_keeps_counting_and_trips_check(env, capsys):
    config, store = env
    name = "n" * 260
    raw = json.loads(config.read_text(encoding="utf-8"))
    raw["sources"].append({"kind": "rss", "name": name, "url": "https://e.example/long"})
    config.write_text(json.dumps(raw), encoding="utf-8")
    for _ in range(3):
        store.record_source_health(name, "rss", status="error", error="down")
    code, _ = _run(config, capsys, "--check", "3")
    assert code == 3
