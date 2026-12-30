"""Reliable SQLite Outbox, DND quiet hours, rate limiting, retry/dead-letter, and Obsidian tests."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from argus.delivery import OutboxDispatcher, is_in_quiet_hours
from argus.models import DeliveryPolicy, Item
from argus.store import Store


def test_quiet_hours_cross_midnight_and_p0_bypass(tmp_path: Path) -> None:
    store = Store(tmp_path / "argus.sqlite3")
    policy = DeliveryPolicy(
        timezone="Asia/Shanghai",
        quiet_hours_start="23:00",
        quiet_hours_end="07:30",
        p0_bypass_quiet_hours=True,
        ntfy_base_url="http://127.0.0.1:18521",
        ntfy_topic="argus-test",
        obsidian_dir=str(tmp_path / "obsidian"),
    )
    # 2026-12-28 16:00 UTC == 2026-12-29 00:00 Asia/Shanghai (inside quiet hours)
    midnight_utc = datetime(2026, 12, 28, 16, 0, tzinfo=timezone.utc)
    quiet, resume = is_in_quiet_hours(policy, now_utc=midnight_utc)
    assert quiet is True
    assert resume > midnight_utc

    p0_item = Item(source="OpenAI", title="P0 Breaking Pricing Cut", url="https://openai.com/p0", score=9.2, priority_tier="P0", summary="P0 summary")
    store.upsert_item(p0_item)

    disp = OutboxDispatcher(store, policy)
    disp.enqueue_item(p0_item)
    disp.enqueue_digest("P1 Digest", "P1 body", tier="P1", window_key="2026-12-28-16")

    sent_channels: list[tuple[str, str]] = []
    stats = disp.flush(now_utc=midnight_utc, custom_sender=lambda ch, p: sent_channels.append((ch, p["priority_tier"])))

    # P0 bypasses DND; P1 ntfy is deferred to quiet_resume; obsidian cards/briefs still archive silently
    assert ("ntfy", "P0") in sent_channels
    assert ("ntfy", "P1") not in sent_channels
    assert stats.deferred_dnd == 1
    assert list((tmp_path / "obsidian" / "cards").glob("*.md"))
    assert list((tmp_path / "obsidian" / "briefs").glob("*.md"))


def test_outbox_idempotency_retry_backoff_dead_letter_and_rate_limit(tmp_path: Path) -> None:
    store = Store(tmp_path / "argus.sqlite3")
    policy = DeliveryPolicy(
        timezone="UTC",
        quiet_hours_start="00:00",
        quiet_hours_end="00:00",  # DND disabled
        max_pushes_per_hour=2,
        max_pushes_per_day=10,
        max_attempts=2,
        base_backoff_seconds=1,
        ntfy_base_url="http://127.0.0.1:18521",
        ntfy_topic="argus-test",
        obsidian_dir=str(tmp_path / "obsidian"),
    )
    item = Item(source="GitHub", title="Critical Release", url="https://github.com/org/repo", score=9.0, priority_tier="P0")
    store.upsert_item(item)
    disp = OutboxDispatcher(store, policy)

    # Enqueue twice -> idempotency guarantees single delivery per channel
    assert disp.enqueue_item(item) == 2  # obsidian + ntfy
    assert disp.enqueue_item(item) == 0

    # Fail ntfy twice -> transitions pending -> retry_wait -> dead_letter
    def _always_fail(ch: str, payload: dict) -> None:
        raise RuntimeError("simulated network outage")

    s1 = disp.flush(custom_sender=_always_fail)
    assert s1.retried == 1
    assert s1.dead_lettered == 0

    # Fast-forward next_attempt_at so retry runs immediately
    with store.connection() as db:
        db.execute("UPDATE delivery_outbox SET next_attempt_at='2020-01-01T00:00:00+00:00' WHERE status='retry_wait'")
    s2 = disp.flush(custom_sender=_always_fail)
    assert s2.dead_lettered == 1
    assert store.stats()["outbox_dead_letter"] == 1

    # Rate limit test (max 2 pushes/hour)
    for i in range(3):
        it = Item(source="Lab", title=f"Urgent {i}", url=f"https://example.org/u{i}", score=9.1, priority_tier="P0")
        store.upsert_item(it)
        disp.enqueue_item(it)
    s3 = disp.flush(custom_sender=lambda ch, p: None)
    assert s3.deferred_rate_limit == 1


def test_atomic_item_outbox_lease_owner_check_and_unique_brief_names(tmp_path: Path) -> None:
    store = Store(tmp_path / "argus.sqlite3")
    policy = DeliveryPolicy(
        timezone="UTC",
        quiet_hours_start="00:00",
        quiet_hours_end="00:00",
        ntfy_base_url="",
        ntfy_topic="",
        obsidian_dir=str(tmp_path / "obsidian"),
    )
    disp = OutboxDispatcher(store, policy)
    it = Item(source="OpenAI", title="Atomic Event", url="https://openai.com/atomic", score=8.9, priority_tier="P0")
    entries = disp.build_item_outbox_entries(it)
    is_new, added = store.upsert_item_with_outbox(it, entries)
    assert is_new is True and added == 1

    # Claim with worker A, renew lease, verify worker B cannot overwrite state
    claimed = store.claim_due_outbox(lease_owner="worker-A", lease_seconds=60)
    assert len(claimed) == 1
    obx_id = claimed[0]["outbox_id"]
    assert store.renew_outbox_lease(obx_id, "worker-A", lease_seconds=90) is True
    assert store.mark_outbox_sent(obx_id, lease_owner="worker-B") is False
    assert store.mark_outbox_sent(obx_id, lease_owner="worker-A", item_id=it.item_id, channel="obsidian") is True

    # Two distinct P1 windows, a weekly report, and two slug-colliding window keys must ALL produce unique files
    disp.enqueue_digest("P1 Morning", "body1", tier="P1", window_key="2026-12-29-0800", kind="p1-digest")
    disp.enqueue_digest("P1 Noon", "body2", tier="P1", window_key="2026-12-29-1200", kind="p1-digest")
    disp.enqueue_digest("Weekly", "body3", tier="P2", window_key="7d-2026-12-29", kind="weekly")
    disp.enqueue_digest("CollideA", "body4", tier="P2", window_key="window/a:1", kind="daily")
    disp.enqueue_digest("CollideB", "body5", tier="P2", window_key="window_a_1", kind="daily")
    disp.flush()
    briefs = sorted(p.name for p in (tmp_path / "obsidian" / "briefs").glob("*.md"))
    assert len(briefs) == 5
    assert any("weekly" in b for b in briefs)

    # Expired lease recovery test: worker B reclaims an expired lease cleanly
    it2 = Item(source="OpenAI", title="Lease Reclaim", url="https://openai.com/reclaim", score=9.0, priority_tier="P0")
    store.upsert_item_with_outbox(it2, disp.build_item_outbox_entries(it2))
    c1 = store.claim_due_outbox(lease_owner="worker-crashed", lease_seconds=60)
    assert len(c1) == 1
    with store.connection() as db:
        db.execute("UPDATE delivery_outbox SET lease_until='2020-01-01T00:00:00+00:00' WHERE outbox_id=?", (c1[0]["outbox_id"],))
    c2 = store.claim_due_outbox(lease_owner="worker-healthy", lease_seconds=60)
    assert len(c2) == 1 and c2[0]["outbox_id"] == c1[0]["outbox_id"]
    assert store.renew_outbox_lease(c1[0]["outbox_id"], "worker-crashed") is False
    assert store.renew_outbox_lease(c1[0]["outbox_id"], "worker-healthy") is True


def test_async_flush_webhook_inside_running_event_loop(tmp_path: Path) -> None:
    import asyncio, http.server, json, socketserver, threading

    received: list[dict] = []

    class Hook(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            n = int(self.headers.get("Content-Length", "0"))
            received.append(json.loads(self.rfile.read(n).decode("utf-8")))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *args):
            pass

    srv = socketserver.TCPServer(("127.0.0.1", 0), Hook)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.handle_request, daemon=True)
    th.start()
    try:
        async def _run() -> None:
            store = Store(tmp_path / "async_hook.sqlite3")
            policy = DeliveryPolicy(
                timezone="UTC",
                quiet_hours_start="00:00",
                quiet_hours_end="00:00",
                ntfy_base_url="",
                ntfy_topic="",
                webhook_url=f"http://127.0.0.1:{port}/hook",
                obsidian_dir=str(tmp_path / "obs"),
            )
            disp = OutboxDispatcher(store, policy, allow_localhost_webhook_ports={("127.0.0.1", port)})
            it = Item(source="Anthropic", title="Async Hook Test", url="https://anthropic.com/hook", score=9.0, priority_tier="P0")
            store.upsert_item_with_outbox(it, disp.build_item_outbox_entries(it))
            # Must succeed inside an already-running event loop without nested asyncio.run()!
            st = await disp.flush_async()
            assert st.sent == 2
            assert not st.errors

        asyncio.run(_run())
        assert len(received) == 1
        assert received[0]["event"] == "argus.intelligence"
    finally:
        srv.server_close()
