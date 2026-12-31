"""Unified SQLite (WAL + FTS5) Memory, Profile, Hunter, and Delivery Outbox store."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from .models import Item, UserProfile, utc_now


def dynamic_source_id(candidate_id: str) -> str:
    """Deterministic source_id for a promoted Hunter candidate."""
    return "dyn-" + hashlib.sha256(candidate_id.encode("utf-8")).hexdigest()[:12]


def dynamic_watch_id(source_id: str) -> str:
    """Deterministic webpage watch_id shared between promotion baseline and scheduled collection."""
    suffix = source_id.split("-", 1)[-1]
    return f"watch-{suffix}"


class Store:
    def __init__(self, path: str | Path, *, read_only: bool = False) -> None:
        self.path = Path(path)
        self.read_only = bool(read_only)
        if not self.read_only:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._initialize()

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        if self.read_only:
            uri = f"file:{self.path.resolve().as_posix()}?mode=ro"
            conn = sqlite3.connect(uri, uri=True, timeout=15.0)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA query_only = ON")
            conn.execute("PRAGMA busy_timeout = 15000")
            try:
                yield conn
            finally:
                conn.close()
            return
        conn = sqlite3.connect(self.path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            yield conn
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _ensure_column(self, db: sqlite3.Connection, table: str, col: str, ddl: str) -> None:
        existing = {row["name"] for row in db.execute(f"PRAGMA table_info({table})").fetchall()}
        if col not in existing:
            db.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")

    def _initialize(self) -> None:
        with self.connection() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS items (
                    item_id TEXT PRIMARY KEY,
                    source TEXT NOT NULL,
                    source_type TEXT NOT NULL DEFAULT 'rss',
                    title TEXT NOT NULL,
                    url TEXT NOT NULL,
                    content TEXT NOT NULL DEFAULT '',
                    published_at TEXT NOT NULL DEFAULT '',
                    collected_at TEXT NOT NULL,
                    tags TEXT NOT NULL DEFAULT '[]',
                    metadata TEXT NOT NULL DEFAULT '{}',
                    score REAL NOT NULL DEFAULT 0,
                    priority_tier TEXT NOT NULL DEFAULT 'P2',
                    cluster_id TEXT NOT NULL DEFAULT '',
                    summary TEXT NOT NULL DEFAULT '',
                    analysis_json TEXT NOT NULL DEFAULT '{}'
                );
                CREATE INDEX IF NOT EXISTS idx_items_collected ON items(collected_at DESC);
                CREATE INDEX IF NOT EXISTS idx_items_score ON items(score DESC);

                CREATE TABLE IF NOT EXISTS event_clusters (
                    cluster_id TEXT PRIMARY KEY,
                    event_key TEXT NOT NULL,
                    title TEXT NOT NULL,
                    first_seen_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    item_count INTEGER NOT NULL DEFAULT 1,
                    max_score REAL NOT NULL DEFAULT 0,
                    tags TEXT NOT NULL DEFAULT '[]',
                    summary TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_clusters_last ON event_clusters(last_seen_at DESC);

                CREATE TABLE IF NOT EXISTS deliveries (
                    item_id TEXT NOT NULL,
                    channel TEXT NOT NULL,
                    delivered_at TEXT NOT NULL,
                    PRIMARY KEY (item_id, channel),
                    FOREIGN KEY (item_id) REFERENCES items(item_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS delivery_outbox (
                    outbox_id TEXT PRIMARY KEY,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    item_id TEXT NOT NULL DEFAULT '',
                    channel TEXT NOT NULL,
                    priority_tier TEXT NOT NULL DEFAULT 'P2',
                    payload_json TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    attempts INTEGER NOT NULL DEFAULT 0,
                    max_attempts INTEGER NOT NULL DEFAULT 4,
                    next_attempt_at TEXT NOT NULL,
                    lease_owner TEXT NOT NULL DEFAULT '',
                    lease_until TEXT NOT NULL DEFAULT '',
                    last_error TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    delivered_at TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_outbox_status_next ON delivery_outbox(status, next_attempt_at);

                CREATE TABLE IF NOT EXISTS feedback (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    item_id TEXT NOT NULL,
                    label TEXT NOT NULL,
                    note TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (item_id) REFERENCES items(item_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS user_profiles (
                    profile_name TEXT PRIMARY KEY,
                    profile_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS webpage_snapshots (
                    snapshot_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    watch_id TEXT NOT NULL,
                    url TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    normalized_text TEXT NOT NULL,
                    diff_summary TEXT NOT NULL DEFAULT '',
                    checked_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_web_snap_watch ON webpage_snapshots(watch_id, snapshot_id DESC);

                CREATE TABLE IF NOT EXISTS hunter_runs (
                    hunt_id TEXT PRIMARY KEY,
                    started_at TEXT NOT NULL,
                    finished_at TEXT NOT NULL,
                    queries_used INTEGER NOT NULL DEFAULT 0,
                    budget_max INTEGER NOT NULL DEFAULT 0,
                    stop_reason TEXT NOT NULL DEFAULT '',
                    candidates_found INTEGER NOT NULL DEFAULT 0,
                    errors TEXT NOT NULL DEFAULT '[]'
                );

                CREATE TABLE IF NOT EXISTS candidate_sources (
                    candidate_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    url TEXT NOT NULL UNIQUE,
                    source_kind TEXT NOT NULL DEFAULT 'rss',
                    discovered_via TEXT NOT NULL DEFAULT '',
                    quality_score REAL NOT NULL DEFAULT 0.0,
                    quality_notes TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'candidate',
                    discovered_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS dynamic_sources (
                    source_id TEXT PRIMARY KEY,
                    candidate_id TEXT NOT NULL UNIQUE,
                    kind TEXT NOT NULL,
                    name TEXT NOT NULL,
                    url TEXT NOT NULL,
                    repo TEXT NOT NULL DEFAULT '',
                    tags TEXT NOT NULL DEFAULT '[]',
                    status TEXT NOT NULL DEFAULT 'pending_verify',
                    last_error TEXT NOT NULL DEFAULT '',
                    last_verified_at TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS deep_research (
                    research_id TEXT PRIMARY KEY,
                    item_id TEXT NOT NULL DEFAULT '',
                    topic TEXT NOT NULL,
                    report_markdown TEXT NOT NULL,
                    citations_json TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS runs (
                    run_id TEXT PRIMARY KEY,
                    started_at TEXT NOT NULL,
                    finished_at TEXT NOT NULL,
                    fetched INTEGER NOT NULL DEFAULT 0,
                    new_items INTEGER NOT NULL DEFAULT 0,
                    delivered INTEGER NOT NULL DEFAULT 0,
                    errors TEXT NOT NULL DEFAULT '[]'
                );

                CREATE TABLE IF NOT EXISTS source_health (
                    source_name TEXT PRIMARY KEY,
                    source_kind TEXT NOT NULL DEFAULT 'rss',
                    status TEXT NOT NULL DEFAULT 'ok',
                    last_run_at TEXT NOT NULL,
                    last_success_at TEXT NOT NULL DEFAULT '',
                    last_fetched INTEGER NOT NULL DEFAULT 0,
                    last_new INTEGER NOT NULL DEFAULT 0,
                    consecutive_failures INTEGER NOT NULL DEFAULT 0,
                    total_runs INTEGER NOT NULL DEFAULT 0,
                    success_runs INTEGER NOT NULL DEFAULT 0,
                    last_latency_ms INTEGER NOT NULL DEFAULT 0,
                    disabled_reason TEXT NOT NULL DEFAULT '',
                    last_error TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS read_items (
                    item_id TEXT PRIMARY KEY,
                    read_at TEXT NOT NULL,
                    FOREIGN KEY (item_id) REFERENCES items(item_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS briefings (
                    brief_id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL DEFAULT 'daily',
                    window_key TEXT NOT NULL UNIQUE,
                    language TEXT NOT NULL DEFAULT 'zh-CN',
                    title TEXT NOT NULL,
                    markdown TEXT NOT NULL,
                    sections_json TEXT NOT NULL DEFAULT '[]',
                    overall_synthesis_json TEXT NOT NULL DEFAULT '{}',
                    item_ids_json TEXT NOT NULL DEFAULT '[]',
                    delivered_channels TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS backup_audits (
                    audit_id TEXT PRIMARY KEY,
                    backup_path TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL DEFAULT 0,
                    integrity_ok INTEGER NOT NULL DEFAULT 0,
                    verified_items INTEGER NOT NULL DEFAULT 0,
                    verified_clusters INTEGER NOT NULL DEFAULT 0,
                    verified_outbox INTEGER NOT NULL DEFAULT 0,
                    error TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS scheduler_state (
                    job_name TEXT PRIMARY KEY,
                    last_run_at TEXT NOT NULL DEFAULT '',
                    last_window_key TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'idle',
                    summary TEXT NOT NULL DEFAULT '',
                    last_error TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS llm_usage_daily (
                    day_key TEXT PRIMARY KEY,
                    calls INTEGER NOT NULL DEFAULT 0,
                    backfill_calls INTEGER NOT NULL DEFAULT 0,
                    prompt_tokens INTEGER NOT NULL DEFAULT 0,
                    completion_tokens INTEGER NOT NULL DEFAULT 0,
                    total_tokens INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS saved_lenses (
                    lens_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    criteria_json TEXT NOT NULL DEFAULT '{}',
                    voice_auto_broadcast INTEGER NOT NULL DEFAULT 0,
                    pinned INTEGER NOT NULL DEFAULT 1,
                    is_builtin INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS voice_broadcasts (
                    broadcast_id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL DEFAULT 'alert',
                    language TEXT NOT NULL DEFAULT 'zh-CN',
                    title TEXT NOT NULL,
                    script_text TEXT NOT NULL,
                    audio_filename TEXT NOT NULL DEFAULT '',
                    audio_ready INTEGER NOT NULL DEFAULT 0,
                    voice_name TEXT NOT NULL DEFAULT 'zh-CN-YunxiNeural',
                    voice_rate TEXT NOT NULL DEFAULT '+6%',
                    priority_tier TEXT NOT NULL DEFAULT 'P1',
                    lens_id TEXT NOT NULL DEFAULT '',
                    item_ids_json TEXT NOT NULL DEFAULT '[]',
                    duration_est_sec INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_voice_broadcasts_created ON voice_broadcasts(created_at DESC);

                CREATE TABLE IF NOT EXISTS mobile_pair_codes (
                    code_hash TEXT PRIMARY KEY,
                    device_label TEXT NOT NULL DEFAULT '手机语音伴侣',
                    expires_at TEXT NOT NULL,
                    used_at TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS mobile_sessions (
                    session_hash TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL UNIQUE,
                    device_label TEXT NOT NULL DEFAULT '手机语音伴侣',
                    user_agent TEXT NOT NULL DEFAULT '',
                    tailscale_user TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    revoked_at TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_mobile_sessions_active ON mobile_sessions(revoked_at, expires_at);

                CREATE TABLE IF NOT EXISTS synthesis_cache (
                    cache_key TEXT PRIMARY KEY,
                    synthesis_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_synthesis_cache_created ON synthesis_cache(created_at DESC);
                """
            )
            # Safe forward migration if upgrading an older ARGUS SQLite file
            self._ensure_column(db, "items", "source_type", "TEXT NOT NULL DEFAULT 'rss'")
            self._ensure_column(db, "items", "priority_tier", "TEXT NOT NULL DEFAULT 'P2'")
            self._ensure_column(db, "items", "cluster_id", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(db, "items", "analysis_json", "TEXT NOT NULL DEFAULT '{}'")
            self._ensure_column(db, "feedback", "note", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(db, "source_health", "total_runs", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(db, "source_health", "success_runs", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(db, "source_health", "last_latency_ms", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(db, "briefings", "language", "TEXT NOT NULL DEFAULT 'zh-CN'")
            self._ensure_column(db, "briefings", "overall_synthesis_json", "TEXT NOT NULL DEFAULT '{}'")
            self._ensure_column(db, "voice_broadcasts", "language", "TEXT NOT NULL DEFAULT 'zh-CN'")
            # Idempotent backfill for legacy DBs upgraded before explicit language columns existed
            db.execute(
                """UPDATE voice_broadcasts
                   SET language='en'
                   WHERE language='zh-CN' AND lower(voice_name) LIKE 'en-%'"""
            )
            db.execute(
                """UPDATE briefings
                   SET language='en'
                   WHERE language='zh-CN'
                     AND (
                       lower(window_key) LIKE '%-en'
                       OR title LIKE '%5-Minute Core Briefing%'
                       OR title LIKE '%Weekly Intelligence Evolution%'
                       OR title LIKE '%Monthly Global Intelligence Review%'
                     )"""
            )
            db.execute("CREATE INDEX IF NOT EXISTS idx_briefings_kind_lang_created ON briefings(kind, language, created_at DESC)")
            db.execute("CREATE INDEX IF NOT EXISTS idx_voice_broadcasts_lang_created ON voice_broadcasts(language, created_at DESC)")
            self._ensure_column(db, "source_health", "disabled_reason", "TEXT NOT NULL DEFAULT ''")
            db.execute("CREATE INDEX IF NOT EXISTS idx_items_tier ON items(priority_tier, score DESC)")
            db.execute("CREATE INDEX IF NOT EXISTS idx_items_cluster ON items(cluster_id)")

            # Standalone FTS5 full-text search index over items
            db.execute(
                """
                CREATE VIRTUAL TABLE IF NOT EXISTS items_fts USING fts5(
                    item_id UNINDEXED,
                    title,
                    summary,
                    content,
                    tags,
                    source
                )
                """
            )

    def _sync_fts(self, db: sqlite3.Connection, item: Item) -> None:
        db.execute("DELETE FROM items_fts WHERE item_id = ?", (item.item_id,))
        chinese_title = str(item.analysis.get("chinese_title", "")) if isinstance(item.analysis, dict) else ""
        title_text = f"{item.title} {chinese_title}".strip()
        db.execute(
            "INSERT INTO items_fts(item_id, title, summary, content, tags, source) VALUES (?, ?, ?, ?, ?, ?)",
            (item.item_id, title_text, item.summary, item.content[:8000], " ".join(item.tags), item.source),
        )

    def rebuild_fts(self) -> int:
        with self.connection() as db:
            db.execute("DELETE FROM items_fts")
            rows = db.execute("SELECT * FROM items").fetchall()
            for r in rows:
                self._sync_fts(db, Item.from_record(dict(r)))
            return len(rows)

    def upsert_item_with_outbox(self, item: Item, outbox_entries: list[dict[str, Any]]) -> tuple[bool, int]:
        """Atomically persist an item, sync FTS5, and enqueue all outbox rows in ONE transaction."""
        record = item.to_record()
        now = utc_now()
        enqueued = 0
        with self.connection() as db:
            existing = db.execute("SELECT item_id FROM items WHERE item_id=?", (item.item_id,)).fetchone()
            db.execute(
                """INSERT INTO items(
                       item_id,source,source_type,title,url,content,published_at,collected_at,
                       tags,metadata,score,priority_tier,cluster_id,summary,analysis_json
                   )
                   VALUES(
                       :item_id,:source,:source_type,:title,:url,:content,:published_at,:collected_at,
                       :tags,:metadata,:score,:priority_tier,:cluster_id,:summary,:analysis_json
                   )
                   ON CONFLICT(item_id) DO UPDATE SET
                     score=excluded.score,
                     priority_tier=excluded.priority_tier,
                     cluster_id=CASE WHEN excluded.cluster_id <> '' THEN excluded.cluster_id ELSE items.cluster_id END,
                     summary=CASE WHEN excluded.summary <> '' THEN excluded.summary ELSE items.summary END,
                     analysis_json=CASE WHEN excluded.analysis_json <> '{}' THEN excluded.analysis_json ELSE items.analysis_json END,
                     tags=excluded.tags,
                     metadata=excluded.metadata""",
                record,
            )
            self._sync_fts(db, item)
            if existing is None:
                for entry in outbox_entries:
                    dup = db.execute(
                        "SELECT 1 FROM delivery_outbox WHERE idempotency_key=?",
                        (entry["idempotency_key"],),
                    ).fetchone()
                    if dup:
                        continue
                    obx_id = "obx-" + uuid.uuid4().hex[:12]
                    db.execute(
                        """INSERT INTO delivery_outbox(
                               outbox_id,idempotency_key,item_id,channel,priority_tier,payload_json,
                               status,attempts,max_attempts,next_attempt_at,created_at,updated_at
                           ) VALUES(?,?,?,?,?,?,'pending',0,?,?,?,?)""",
                        (
                            obx_id,
                            entry["idempotency_key"],
                            item.item_id,
                            entry["channel"],
                            entry["priority_tier"],
                            json.dumps(entry["payload"], ensure_ascii=False),
                            int(entry.get("max_attempts", 4)),
                            now,
                            now,
                            now,
                        ),
                    )
                    enqueued += 1
            return existing is None, enqueued

    def upsert_item(self, item: Item) -> bool:
        record = item.to_record()
        with self.connection() as db:
            existing = db.execute("SELECT item_id FROM items WHERE item_id=?", (item.item_id,)).fetchone()
            db.execute(
                """INSERT INTO items(
                       item_id,source,source_type,title,url,content,published_at,collected_at,
                       tags,metadata,score,priority_tier,cluster_id,summary,analysis_json
                   )
                   VALUES(
                       :item_id,:source,:source_type,:title,:url,:content,:published_at,:collected_at,
                       :tags,:metadata,:score,:priority_tier,:cluster_id,:summary,:analysis_json
                   )
                   ON CONFLICT(item_id) DO UPDATE SET
                     score=excluded.score,
                     priority_tier=excluded.priority_tier,
                     cluster_id=CASE WHEN excluded.cluster_id <> '' THEN excluded.cluster_id ELSE items.cluster_id END,
                     summary=CASE WHEN excluded.summary <> '' THEN excluded.summary ELSE items.summary END,
                     analysis_json=CASE WHEN excluded.analysis_json <> '{}' THEN excluded.analysis_json ELSE items.analysis_json END,
                     tags=excluded.tags,
                     metadata=excluded.metadata""",
                record,
            )
            self._sync_fts(db, item)
            return existing is None

    def update_item_with_outbox(
        self,
        item: Item,
        outbox_entries: list[dict[str, Any]],
        *,
        reconcile_clusters: list[str] | None = None,
    ) -> int:
        """Atomically persist an updated/upgraded item, enqueue missing idempotent outbox rows, and reconcile cluster counts."""
        now = utc_now()
        enqueued = 0
        with self.connection() as db:
            db.execute(
                """UPDATE items
                   SET source=?, source_type=?, content=?, score=?, priority_tier=?, cluster_id=?, summary=?, analysis_json=?, tags=?, metadata=?
                   WHERE item_id=?""",
                (
                    item.source,
                    item.source_type,
                    item.content,
                    float(item.score),
                    item.priority_tier,
                    item.cluster_id,
                    item.summary,
                    json.dumps(item.analysis, ensure_ascii=False),
                    json.dumps(item.tags, ensure_ascii=False),
                    json.dumps(item.metadata, ensure_ascii=False),
                    item.item_id,
                ),
            )
            self._sync_fts(db, item)
            for entry in outbox_entries:
                dup = db.execute(
                    "SELECT 1 FROM delivery_outbox WHERE idempotency_key=?",
                    (entry["idempotency_key"],),
                ).fetchone()
                if dup:
                    continue
                obx_id = "obx-" + uuid.uuid4().hex[:12]
                db.execute(
                    """INSERT INTO delivery_outbox(
                           outbox_id,idempotency_key,item_id,channel,priority_tier,payload_json,
                           status,attempts,max_attempts,next_attempt_at,created_at,updated_at
                       ) VALUES(?,?,?,?,?,?,'pending',0,?,?,?,?)""",
                    (
                        obx_id,
                        entry["idempotency_key"],
                        item.item_id,
                        entry["channel"],
                        entry["priority_tier"],
                        json.dumps(entry["payload"], ensure_ascii=False),
                        int(entry.get("max_attempts", 4)),
                        now,
                        now,
                        now,
                    ),
                )
                enqueued += 1
            for cid in dict.fromkeys(c for c in (reconcile_clusters or [item.cluster_id]) if c):
                agg = db.execute(
                    "SELECT COUNT(*) AS cnt, COALESCE(MAX(score), 0.0) AS max_s FROM items WHERE cluster_id=?",
                    (cid,),
                ).fetchone()
                cnt = int(agg["cnt"] or 0) if agg else 0
                if cnt <= 0:
                    db.execute("DELETE FROM event_clusters WHERE cluster_id=?", (cid,))
                else:
                    db.execute(
                        "UPDATE event_clusters SET item_count=?, max_score=? WHERE cluster_id=?",
                        (cnt, float(agg["max_s"] or 0.0), cid),
                    )
        return enqueued

    def update_item(self, item: Item) -> None:
        with self.connection() as db:
            db.execute(
                """UPDATE items
                   SET source=?, source_type=?, content=?, score=?, priority_tier=?, cluster_id=?, summary=?, analysis_json=?, tags=?, metadata=?
                   WHERE item_id=?""",
                (
                    item.source,
                    item.source_type,
                    item.content,
                    float(item.score),
                    item.priority_tier,
                    item.cluster_id,
                    item.summary,
                    json.dumps(item.analysis, ensure_ascii=False),
                    json.dumps(item.tags, ensure_ascii=False),
                    json.dumps(item.metadata, ensure_ascii=False),
                    item.item_id,
                ),
            )
            self._sync_fts(db, item)

    def has_url(self, url: str) -> bool:
        if not url:
            return False
        with self.connection() as db:
            return db.execute("SELECT 1 FROM items WHERE url=? LIMIT 1", (url.strip(),)).fetchone() is not None

    def recent_items(self, limit: int = 50, minimum_score: float = 0.0, tier: str | None = None, since_iso: str | None = None) -> list[Item]:
        clauses = ["score >= ?"]
        params: list[Any] = [minimum_score]
        if tier:
            clauses.append("priority_tier = ?")
            params.append(tier)
        if since_iso:
            clauses.append("collected_at >= ?")
            params.append(since_iso)
        params.append(max(1, min(limit, 500)))
        sql = f"SELECT * FROM items WHERE {' AND '.join(clauses)} ORDER BY collected_at DESC, score DESC LIMIT ?"
        with self.connection() as db:
            rows = db.execute(sql, params).fetchall()
        return [Item.from_record(dict(row)) for row in rows]

    def all_items(self) -> list[Item]:
        """Return the entire items corpus ordered by recency/score without a 500-row cap."""
        with self.connection() as db:
            rows = db.execute("SELECT * FROM items ORDER BY collected_at DESC, score DESC").fetchall()
        return [Item.from_record(dict(row)) for row in rows]

    def list_cluster_siblings(self, cluster_id: str, exclude_item_id: str = "", limit: int = 8) -> list[Item]:
        if not cluster_id:
            return []
        with self.connection() as db:
            rows = db.execute(
                """SELECT * FROM items
                   WHERE cluster_id=? AND item_id <> ?
                   ORDER BY score DESC, collected_at DESC LIMIT ?""",
                (cluster_id, exclude_item_id, max(1, min(limit, 30))),
            ).fetchall()
        return [Item.from_record(dict(r)) for r in rows]

    def item_delivery_map(self) -> dict[str, list[dict[str, Any]]]:
        """Return delivery records grouped by item_id across outbox and legacy deliveries."""
        out: dict[str, list[dict[str, Any]]] = {}
        with self.connection() as db:
            for r in db.execute(
                """SELECT item_id, channel, priority_tier, status, attempts, last_error, delivered_at, updated_at
                   FROM delivery_outbox WHERE item_id <> '' ORDER BY updated_at DESC"""
            ).fetchall():
                d = dict(r)
                out.setdefault(str(d["item_id"]), []).append(d)
            for r in db.execute("SELECT item_id, channel, delivered_at FROM deliveries").fetchall():
                iid = str(r["item_id"])
                existing = out.get(iid, [])
                if not any(e.get("channel") == r["channel"] and e.get("status") == "sent" for e in existing):
                    out.setdefault(iid, []).append(
                        {
                            "item_id": iid,
                            "channel": r["channel"],
                            "priority_tier": "",
                            "status": "sent",
                            "attempts": 1,
                            "last_error": "",
                            "delivered_at": r["delivered_at"],
                            "updated_at": r["delivered_at"],
                        }
                    )
        return out

    def get_item(self, item_id: str) -> Item | None:
        with self.connection() as db:
            row = db.execute("SELECT * FROM items WHERE item_id=?", (item_id,)).fetchone()
        return Item.from_record(dict(row)) if row else None

    def search_items(self, query: str, limit: int = 20) -> list[Item]:
        import re as _re

        q = (query or "").strip()
        if not q:
            return self.recent_items(limit=limit)
        # Extract both Latin technical tokens and CJK terms for robust multilingual search
        terms = [t.replace('"', "") for t in _re.findall(r"[A-Za-z0-9_+#.-]{2,}|[\u4e00-\u9fff]{2,6}", q)]
        # Filter ultra-generic Chinese filler terms when specific entity terms exist
        stop = {"最近", "有哪些", "什么", "值得", "关注", "新进展", "如何", "怎么", "一下", "相关", "重要", "动态"}
        filtered = [t for t in dict.fromkeys(terms) if t not in stop] or terms
        fts_expr = " OR ".join(f'"{t}"' for t in filtered[:10])
        with self.connection() as db:
            rows = []
            if fts_expr:
                try:
                    rows = db.execute(
                        """SELECT i.* FROM items_fts f
                           JOIN items i ON i.item_id = f.item_id
                           WHERE items_fts MATCH ?
                           ORDER BY bm25(items_fts), i.score DESC
                           LIMIT ?""",
                        (fts_expr, max(1, min(limit, 100))),
                    ).fetchall()
                except sqlite3.OperationalError:
                    rows = []
            if not rows:
                like = f"%{q}%"
                rows = db.execute(
                    """SELECT * FROM items
                       WHERE title LIKE ? OR summary LIKE ? OR content LIKE ? OR tags LIKE ? OR analysis_json LIKE ?
                       ORDER BY score DESC, collected_at DESC LIMIT ?""",
                    (like, like, like, like, like, max(1, min(limit, 100))),
                ).fetchall()
        return [Item.from_record(dict(r)) for r in rows]

    def search_public_items(self, query: str, limit: int = 30) -> list[Item]:
        """Public-safe search restricted strictly to approved public text fields.

        Never scans raw scraped `content`, `metadata`, or raw `analysis_json` blobs.
        """
        import re as _re

        q = (query or "").strip()[:120]
        capped_limit = max(1, min(int(limit or 30), 60))
        if not q:
            return self.recent_items(limit=capped_limit)
        terms = [t.replace('"', "") for t in _re.findall(r"[A-Za-z0-9_+#.-]{2,}|[\u4e00-\u9fff]{2,6}", q)]
        stop = {"最近", "有哪些", "什么", "值得", "关注", "新进展", "如何", "怎么", "一下", "相关", "重要", "动态"}
        filtered = [t for t in dict.fromkeys(terms) if t not in stop] or terms
        fts_expr = (
            "{title summary tags source} : (" + " OR ".join(f'"{t}"' for t in filtered[:8]) + ")"
            if filtered
            else ""
        )
        like_escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        like = f"%{like_escaped}%"
        fetch_n = capped_limit * 2
        with self.connection() as db:
            rows = []
            if fts_expr:
                try:
                    rows = db.execute(
                        """SELECT i.* FROM items_fts f
                           JOIN items i ON i.item_id = f.item_id
                           WHERE items_fts MATCH ?
                           ORDER BY bm25(items_fts), i.score DESC
                           LIMIT ?""",
                        (fts_expr, fetch_n),
                    ).fetchall()
                except sqlite3.OperationalError:
                    rows = []
            if not rows:
                try:
                    rows = db.execute(
                        """SELECT * FROM items
                           WHERE title LIKE ? ESCAPE '\\'
                              OR summary LIKE ? ESCAPE '\\'
                              OR tags LIKE ? ESCAPE '\\'
                              OR source LIKE ? ESCAPE '\\'
                              OR (json_valid(analysis_json) AND (
                                   COALESCE(json_extract(analysis_json, '$.chinese_title'), '') LIKE ? ESCAPE '\\'
                                OR COALESCE(json_extract(analysis_json, '$.english_title'), '') LIKE ? ESCAPE '\\'
                                OR COALESCE(json_extract(analysis_json, '$.summary_zh'), '') LIKE ? ESCAPE '\\'
                                OR COALESCE(json_extract(analysis_json, '$.summary_en'), '') LIKE ? ESCAPE '\\'
                              ))
                           ORDER BY score DESC, collected_at DESC
                           LIMIT ?""",
                        (like, like, like, like, like, like, like, like, fetch_n),
                    ).fetchall()
                except sqlite3.OperationalError:
                    rows = db.execute(
                        """SELECT * FROM items
                           WHERE title LIKE ? ESCAPE '\\'
                              OR summary LIKE ? ESCAPE '\\'
                              OR tags LIKE ? ESCAPE '\\'
                              OR source LIKE ? ESCAPE '\\'
                           ORDER BY score DESC, collected_at DESC
                           LIMIT ?""",
                        (like, like, like, like, fetch_n),
                    ).fetchall()
        return [Item.from_record(dict(r)) for r in rows]

    # ---------- Event Clusters ----------
    def upsert_cluster(self, event_key: str, title: str, score: float, tags: list[str], summary: str = "") -> str:
        norm_key = event_key.strip().lower()[:120] or hashlib.sha256(title.lower().encode()).hexdigest()[:16]
        cluster_id = "evt-" + hashlib.sha256(norm_key.encode()).hexdigest()[:12]
        now = utc_now()
        with self.connection() as db:
            existing = db.execute("SELECT item_count, max_score FROM event_clusters WHERE cluster_id=?", (cluster_id,)).fetchone()
            if existing:
                db.execute(
                    """UPDATE event_clusters
                       SET last_seen_at=?, item_count=item_count+1, max_score=MAX(max_score, ?),
                           summary=CASE WHEN ? <> '' THEN ? ELSE summary END
                       WHERE cluster_id=?""",
                    (now, float(score), summary, summary, cluster_id),
                )
            else:
                db.execute(
                    """INSERT INTO event_clusters(cluster_id,event_key,title,first_seen_at,last_seen_at,item_count,max_score,tags,summary)
                       VALUES(?,?,?,?,?,1,?,?,?)""",
                    (cluster_id, norm_key, title[:200], now, now, float(score), json.dumps(tags, ensure_ascii=False), summary[:1000]),
                )
        return cluster_id

    def reconcile_cluster_counts(self, cluster_ids: list[str] | None = None) -> None:
        """Recalculate true item_count / max_score for clusters and prune orphaned 0-item rows."""
        targets = [c for c in dict.fromkeys(cluster_ids or []) if c]
        with self.connection() as db:
            if targets:
                rows = [(cid,) for cid in targets]
            else:
                rows = [(r["cluster_id"],) for r in db.execute("SELECT cluster_id FROM event_clusters").fetchall()]
            for (cid,) in rows:
                agg = db.execute(
                    "SELECT COUNT(*) AS cnt, COALESCE(MAX(score), 0.0) AS max_s FROM items WHERE cluster_id=?",
                    (cid,),
                ).fetchone()
                cnt = int(agg["cnt"] or 0) if agg else 0
                if cnt <= 0:
                    db.execute("DELETE FROM event_clusters WHERE cluster_id=?", (cid,))
                else:
                    db.execute(
                        "UPDATE event_clusters SET item_count=?, max_score=? WHERE cluster_id=?",
                        (cnt, float(agg["max_s"] or 0.0), cid),
                    )

    def list_clusters(self, limit: int = 30) -> list[dict[str, Any]]:
        with self.connection() as db:
            rows = db.execute(
                "SELECT * FROM event_clusters ORDER BY last_seen_at DESC, max_score DESC LIMIT ?",
                (max(1, min(limit, 200)),),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["tags"] = json.loads(d["tags"])
            except json.JSONDecodeError:
                d["tags"] = []
            out.append(d)
        return out

    # ---------- Profile & Feedback ----------
    def save_profile(self, profile: UserProfile) -> None:
        profile.updated_at = utc_now()
        with self.connection() as db:
            db.execute(
                """INSERT INTO user_profiles(profile_name, profile_json, updated_at)
                   VALUES(?, ?, ?)
                   ON CONFLICT(profile_name) DO UPDATE SET profile_json=excluded.profile_json, updated_at=excluded.updated_at""",
                (profile.profile_name, profile.model_dump_json(), profile.updated_at),
            )

    def load_profile(self, profile_name: str) -> UserProfile | None:
        with self.connection() as db:
            row = db.execute("SELECT profile_json FROM user_profiles WHERE profile_name=?", (profile_name,)).fetchone()
        if not row:
            return None
        return UserProfile.model_validate_json(row["profile_json"])

    # ---------- Overall Synthesis Cache ----------
    def get_cached_synthesis(self, cache_key: str, *, max_age_seconds: int = 21600) -> dict[str, Any] | None:
        if not cache_key:
            return None
        try:
            with self.connection() as db:
                row = db.execute(
                    "SELECT synthesis_json, created_at FROM synthesis_cache WHERE cache_key=?",
                    (cache_key,),
                ).fetchone()
        except sqlite3.OperationalError:
            return None
        if not row:
            return None
        created_raw = str(row["created_at"] or "").strip()
        if not created_raw:
            return None
        try:
            dt = datetime.fromisoformat(created_raw.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            age_sec = (datetime.now(timezone.utc) - dt).total_seconds()
            if age_sec < -300:
                return None
            if max_age_seconds > 0 and age_sec > max_age_seconds:
                return None
        except ValueError:
            return None
        try:
            parsed = json.loads(row["synthesis_json"] or "{}")
            return parsed if isinstance(parsed, dict) else None
        except Exception:
            return None

    def save_cached_synthesis(self, cache_key: str, synthesis: dict[str, Any]) -> None:
        if self.read_only or not cache_key or not isinstance(synthesis, dict):
            return
        now_iso = utc_now()
        payload = json.dumps(synthesis, ensure_ascii=False)
        with self.connection() as db:
            db.execute(
                """INSERT INTO synthesis_cache(cache_key, synthesis_json, created_at)
                   VALUES(?, ?, ?)
                   ON CONFLICT(cache_key) DO UPDATE SET synthesis_json=excluded.synthesis_json, created_at=excluded.created_at""",
                (cache_key, payload, now_iso),
            )
            db.execute(
                """DELETE FROM synthesis_cache
                   WHERE cache_key NOT IN (
                       SELECT cache_key FROM synthesis_cache ORDER BY created_at DESC LIMIT 40
                   )"""
            )

    def clear_synthesis_cache(self) -> None:
        if self.read_only:
            return
        try:
            with self.connection() as db:
                db.execute("DELETE FROM synthesis_cache")
        except sqlite3.OperationalError:
            pass

    def record_feedback(self, item_id: str, label: str, note: str = "") -> None:
        allowed = {"saved", "ignored", "not_interested", "deep_research", "relevant", "irrelevant", "dismissed"}
        if label not in allowed:
            raise ValueError(f"Unsupported feedback label: {label}")
        with self.connection() as db:
            if not db.execute("SELECT 1 FROM items WHERE item_id=?", (item_id,)).fetchone():
                raise KeyError(item_id)
            db.execute(
                "INSERT INTO feedback(item_id,label,note,created_at) VALUES(?,?,?,?)",
                (item_id, label, note[:500], utc_now()),
            )

    def item_feedback(self, item_id: str) -> list[dict[str, Any]]:
        with self.connection() as db:
            rows = db.execute(
                "SELECT label, note, created_at FROM feedback WHERE item_id=? ORDER BY created_at DESC",
                (item_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def source_feedback_bias(self, source: str) -> float:
        with self.connection() as db:
            rows = db.execute(
                """SELECT f.label, COUNT(*) AS count
                   FROM feedback f JOIN items i ON i.item_id=f.item_id
                   WHERE i.source=? GROUP BY f.label""",
                (source,),
            ).fetchall()
        pos = sum(int(r["count"]) for r in rows if r["label"] in {"relevant", "saved", "deep_research"})
        neg = sum(int(r["count"]) for r in rows if r["label"] in {"irrelevant", "dismissed", "ignored", "not_interested"})
        return max(-2.0, min(2.0, 0.45 * (pos - neg)))

    def tag_feedback_bias(self, tags: list[str]) -> float:
        if not tags:
            return 0.0
        with self.connection() as db:
            rows = db.execute(
                "SELECT f.label, i.tags FROM feedback f JOIN items i ON i.item_id=f.item_id ORDER BY f.id DESC LIMIT 200"
            ).fetchall()
        tag_set = {t.lower() for t in tags}
        delta = 0.0
        for r in rows:
            try:
                it_tags = {str(t).lower() for t in json.loads(r["tags"])}
            except Exception:
                continue
            if not (tag_set & it_tags):
                continue
            if r["label"] in {"saved", "relevant", "deep_research"}:
                delta += 0.25
            elif r["label"] in {"not_interested", "irrelevant", "ignored", "dismissed"}:
                delta -= 0.35
        return max(-1.5, min(1.5, delta))

    # ---------- Legacy + Reliable Outbox Delivery ----------
    def was_delivered(self, item_id: str, channel: str) -> bool:
        with self.connection() as db:
            if db.execute("SELECT 1 FROM deliveries WHERE item_id=? AND channel=?", (item_id, channel)).fetchone():
                return True
            if db.execute(
                "SELECT 1 FROM delivery_outbox WHERE item_id=? AND channel=? AND status='sent'",
                (item_id, channel),
            ).fetchone():
                return True
        return False

    def mark_delivered(self, item_id: str, channel: str) -> None:
        with self.connection() as db:
            db.execute(
                "INSERT OR IGNORE INTO deliveries(item_id,channel,delivered_at) VALUES(?,?,?)",
                (item_id, channel, utc_now()),
            )

    def enqueue_outbox(
        self,
        *,
        idempotency_key: str,
        channel: str,
        priority_tier: str,
        payload: dict[str, Any],
        item_id: str = "",
        max_attempts: int = 4,
    ) -> tuple[str, bool]:
        now = utc_now()
        outbox_id = "obx-" + uuid.uuid4().hex[:12]
        with self.connection() as db:
            existing = db.execute(
                "SELECT outbox_id FROM delivery_outbox WHERE idempotency_key=?",
                (idempotency_key,),
            ).fetchone()
            if existing:
                return str(existing["outbox_id"]), False
            db.execute(
                """INSERT INTO delivery_outbox(
                       outbox_id,idempotency_key,item_id,channel,priority_tier,payload_json,
                       status,attempts,max_attempts,next_attempt_at,created_at,updated_at
                   ) VALUES(?,?,?,?,?,?,'pending',0,?,?,?,?)""",
                (
                    outbox_id,
                    idempotency_key,
                    item_id,
                    channel,
                    priority_tier,
                    json.dumps(payload, ensure_ascii=False),
                    max_attempts,
                    now,
                    now,
                    now,
                ),
            )
            return outbox_id, True

    def claim_due_outbox(self, lease_owner: str, lease_seconds: int = 120, limit: int = 20) -> list[dict[str, Any]]:
        now_dt = datetime.now(timezone.utc).replace(microsecond=0)
        now = now_dt.isoformat()
        lease_until = (now_dt + timedelta(seconds=lease_seconds)).isoformat()
        with self.connection() as db:
            # Reclaim expired leases from crashed workers
            db.execute(
                """UPDATE delivery_outbox
                   SET status='retry_wait', lease_owner='', lease_until='', updated_at=?
                   WHERE status='leased' AND lease_until <> '' AND lease_until <= ?""",
                (now, now),
            )
            rows = db.execute(
                """SELECT * FROM delivery_outbox
                   WHERE status IN ('pending', 'retry_wait', 'suppressed_dnd', 'suppressed_rate_limit')
                     AND next_attempt_at <= ?
                   ORDER BY CASE priority_tier WHEN 'P0' THEN 0 WHEN 'P1' THEN 1 ELSE 2 END, created_at ASC
                   LIMIT ?""",
                (now, max(1, min(limit, 100))),
            ).fetchall()
            claimed: list[dict[str, Any]] = []
            for r in rows:
                cur = db.execute(
                    """UPDATE delivery_outbox
                       SET status='leased', lease_owner=?, lease_until=?, updated_at=?
                       WHERE outbox_id=? AND status IN ('pending', 'retry_wait', 'suppressed_dnd', 'suppressed_rate_limit')""",
                    (lease_owner, lease_until, now, r["outbox_id"]),
                )
                if cur.rowcount == 1:
                    d = dict(r)
                    d["payload"] = json.loads(d["payload_json"])
                    claimed.append(d)
            return claimed

    def renew_outbox_lease(self, outbox_id: str, lease_owner: str, lease_seconds: int = 120) -> bool:
        now_dt = datetime.now(timezone.utc).replace(microsecond=0)
        lease_until = (now_dt + timedelta(seconds=lease_seconds)).isoformat()
        with self.connection() as db:
            cur = db.execute(
                """UPDATE delivery_outbox
                   SET lease_until=?, updated_at=?
                   WHERE outbox_id=? AND status='leased' AND lease_owner=?""",
                (lease_until, now_dt.isoformat(), outbox_id, lease_owner),
            )
            return cur.rowcount == 1

    def mark_outbox_sent(self, outbox_id: str, *, lease_owner: str, item_id: str = "", channel: str = "") -> bool:
        now = utc_now()
        with self.connection() as db:
            cur = db.execute(
                """UPDATE delivery_outbox
                   SET status='sent', lease_owner='', lease_until='', delivered_at=?, updated_at=?, last_error=''
                   WHERE outbox_id=? AND status='leased' AND lease_owner=?""",
                (now, now, outbox_id, lease_owner),
            )
            if cur.rowcount != 1:
                return False
            if item_id and channel:
                db.execute(
                    "INSERT OR IGNORE INTO deliveries(item_id,channel,delivered_at) VALUES(?,?,?)",
                    (item_id, channel, now),
                )
            return True

    def mark_outbox_deferred(self, outbox_id: str, *, lease_owner: str, status: str, next_attempt_at: str, reason: str) -> bool:
        now = utc_now()
        with self.connection() as db:
            cur = db.execute(
                """UPDATE delivery_outbox
                   SET status=?, lease_owner='', lease_until='', next_attempt_at=?, last_error=?, updated_at=?
                   WHERE outbox_id=? AND status='leased' AND lease_owner=?""",
                (status, next_attempt_at, reason[:500], now, outbox_id, lease_owner),
            )
            return cur.rowcount == 1

    def mark_outbox_failed(
        self,
        outbox_id: str,
        *,
        lease_owner: str,
        error: str,
        base_backoff_seconds: int = 30,
        payload: dict[str, Any] | None = None,
        partly_delivered: bool = False,
    ) -> str:
        """Record a failed attempt; `payload` keeps which targets are finished so a retry skips them."""
        now_dt = datetime.now(timezone.utc).replace(microsecond=0)
        now = now_dt.isoformat()
        with self.connection() as db:
            row = db.execute(
                "SELECT attempts, max_attempts FROM delivery_outbox WHERE outbox_id=? AND status='leased' AND lease_owner=?",
                (outbox_id, lease_owner),
            ).fetchone()
            if not row:
                return "lease_lost"
            attempts = int(row["attempts"]) + 1
            max_attempts = int(row["max_attempts"])
            if attempts >= max_attempts:
                new_status = "dead_letter"
                next_at = now
            else:
                new_status = "retry_wait"
                delay = base_backoff_seconds * (2 ** (attempts - 1))
                next_at = (now_dt + timedelta(seconds=delay)).isoformat()
            cur = db.execute(
                """UPDATE delivery_outbox
                   SET status=?, attempts=?, next_attempt_at=?, lease_owner='', lease_until='', last_error=?, updated_at=?,
                       payload_json=COALESCE(?, payload_json),
                       delivered_at=CASE WHEN ? AND delivered_at='' THEN ? ELSE delivered_at END
                   WHERE outbox_id=? AND status='leased' AND lease_owner=?""",
                (
                    new_status, attempts, next_at, error[:500], now,
                    None if payload is None else json.dumps(payload, ensure_ascii=False),
                    partly_delivered, now, outbox_id, lease_owner,
                ),
            )
            return new_status if cur.rowcount == 1 else "lease_lost"

    def count_sent_pushes_since(self, since_iso: str, channels: tuple[str, ...] = ("ntfy", "apprise", "webhook")) -> int:
        placeholders = ",".join("?" for _ in channels)
        with self.connection() as db:
            row = db.execute(
                f"SELECT COUNT(*) FROM delivery_outbox WHERE delivered_at >= ? AND channel IN ({placeholders})",
                (since_iso, *channels),
            ).fetchone()
            return int(row[0]) if row else 0

    def list_outbox(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.connection() as db:
            rows = db.execute(
                "SELECT * FROM delivery_outbox ORDER BY updated_at DESC LIMIT ?",
                (max(1, min(limit, 200)),),
            ).fetchall()
        return [dict(r) for r in rows]

    # ---------- Webpage Snapshots ----------
    def latest_webpage_snapshot(self, watch_id: str) -> dict[str, Any] | None:
        with self.connection() as db:
            row = db.execute(
                "SELECT * FROM webpage_snapshots WHERE watch_id=? ORDER BY snapshot_id DESC LIMIT 1",
                (watch_id,),
            ).fetchone()
        return dict(row) if row else None

    def save_webpage_snapshot(self, watch_id: str, url: str, content_hash: str, normalized_text: str, diff_summary: str = "") -> None:
        with self.connection() as db:
            db.execute(
                """INSERT INTO webpage_snapshots(watch_id,url,content_hash,normalized_text,diff_summary,checked_at)
                   VALUES(?,?,?,?,?,?)""",
                (watch_id, url, content_hash, normalized_text[:100_000], diff_summary[:10_000], utc_now()),
            )

    def list_webpage_snapshots(self, limit: int = 30) -> list[dict[str, Any]]:
        with self.connection() as db:
            rows = db.execute(
                """SELECT s.* FROM webpage_snapshots s
                   INNER JOIN (
                       SELECT watch_id, MAX(snapshot_id) AS max_id FROM webpage_snapshots GROUP BY watch_id
                   ) latest ON s.watch_id = latest.watch_id AND s.snapshot_id = latest.max_id
                   ORDER BY s.snapshot_id DESC LIMIT ?""",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def list_webpage_snapshots_enriched(self, limit: int | None = None) -> list[dict[str, Any]]:
        """Latest snapshot per watch_id along with snapshot_count and real diff_count (untruncated when limit=None)."""
        sql = """SELECT s.snapshot_id, s.watch_id, s.url, s.content_hash, s.diff_summary, s.checked_at,
                          substr(s.normalized_text, 1, 600) AS normalized_excerpt,
                          agg.snapshot_count, agg.diff_count
                   FROM webpage_snapshots s
                   INNER JOIN (
                       SELECT watch_id,
                              MAX(snapshot_id) AS max_id,
                              COUNT(*) AS snapshot_count,
                              SUM(CASE WHEN diff_summary NOT IN ('', '[initial baseline]', '(baseline captured)') THEN 1 ELSE 0 END) AS diff_count
                       FROM webpage_snapshots
                       GROUP BY watch_id
                   ) agg ON s.watch_id = agg.watch_id AND s.snapshot_id = agg.max_id
                   ORDER BY s.snapshot_id DESC"""
        with self.connection() as db:
            if limit is not None:
                rows = db.execute(sql + " LIMIT ?", (max(1, int(limit)),)).fetchall()
            else:
                rows = db.execute(sql).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["snapshot_count"] = int(d.get("snapshot_count") or 0)
            d["diff_count"] = int(d.get("diff_count") or 0)
            has_real_diff = bool(d["diff_summary"] and d["diff_summary"] not in {"[initial baseline]", "(baseline captured)"})
            d["status"] = "changed" if has_real_diff else "baseline"
            out.append(d)
        return out

    def get_candidate_source(self, candidate_id: str) -> dict[str, Any] | None:
        with self.connection() as db:
            row = db.execute("SELECT * FROM candidate_sources WHERE candidate_id=?", (candidate_id,)).fetchone()
        return dict(row) if row else None

    def upsert_dynamic_source(
        self,
        *,
        candidate_id: str,
        kind: str,
        name: str,
        url: str,
        repo: str = "",
        tags: list[str] | None = None,
        status: str = "active",
        last_error: str = "",
        last_verified_at: str = "",
    ) -> dict[str, Any]:
        sid = dynamic_source_id(candidate_id)
        now = utc_now()
        tags_json = json.dumps(tags or ["hunter-promoted"], ensure_ascii=False)
        with self.connection() as db:
            db.execute(
                """INSERT INTO dynamic_sources(
                       source_id,candidate_id,kind,name,url,repo,tags,status,last_error,last_verified_at,created_at,updated_at
                   ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(candidate_id) DO UPDATE SET
                     kind=excluded.kind,
                     name=excluded.name,
                     url=excluded.url,
                     repo=excluded.repo,
                     tags=excluded.tags,
                     status=excluded.status,
                     last_error=excluded.last_error,
                     last_verified_at=CASE WHEN excluded.last_verified_at <> '' THEN excluded.last_verified_at ELSE dynamic_sources.last_verified_at END,
                     updated_at=excluded.updated_at""",
                (sid, candidate_id, kind, name[:200], url[:2000], repo[:200], tags_json, status, last_error[:500], last_verified_at, now, now),
            )
            row = db.execute("SELECT * FROM dynamic_sources WHERE candidate_id=?", (candidate_id,)).fetchone()
        d = dict(row)
        try:
            d["tags"] = json.loads(d["tags"])
        except Exception:
            d["tags"] = []
        return d

    def get_dynamic_source_by_candidate(self, candidate_id: str) -> dict[str, Any] | None:
        with self.connection() as db:
            row = db.execute("SELECT * FROM dynamic_sources WHERE candidate_id=?", (candidate_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        try:
            d["tags"] = json.loads(d["tags"])
        except Exception:
            d["tags"] = []
        return d

    def list_dynamic_sources(self, status: str | None = None) -> list[dict[str, Any]]:
        with self.connection() as db:
            if status:
                rows = db.execute(
                    "SELECT * FROM dynamic_sources WHERE status=? ORDER BY updated_at DESC",
                    (status,),
                ).fetchall()
            else:
                rows = db.execute("SELECT * FROM dynamic_sources ORDER BY updated_at DESC").fetchall()
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["tags"] = json.loads(d["tags"])
            except Exception:
                d["tags"] = []
            out.append(d)
        return out

    def delete_dynamic_source(self, source_id: str) -> bool:
        with self.connection() as db:
            cur = db.execute("DELETE FROM dynamic_sources WHERE source_id=?", (source_id,))
            return cur.rowcount > 0

    def set_dynamic_source_status(self, source_id: str, status: str, reason: str = "") -> bool:
        now = utc_now()
        with self.connection() as db:
            cur = db.execute(
                "UPDATE dynamic_sources SET status=?, last_error=?, updated_at=? WHERE source_id=?",
                (status[:32], reason[:400], now, source_id),
            )
            return cur.rowcount > 0

    def reserve_llm_call(self, *, daily_call_cap: int, is_backfill: bool = False, day_key: str = "") -> bool:
        """Atomically reserve one LLM call slot (collect or backfill) inside a BEGIN IMMEDIATE SQLite transaction."""
        dk = day_key or datetime.now(timezone.utc).strftime("%Y-%m-%d")
        now = utc_now()
        cap = max(0, int(daily_call_cap))
        if cap <= 0:
            return False
        bf_inc = 1 if is_backfill else 0
        db = sqlite3.connect(self.path, timeout=30.0, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout = 30000")
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT calls FROM llm_usage_daily WHERE day_key=?", (dk,)).fetchone()
            cur_calls = int(row["calls"]) if row else 0
            if cur_calls >= cap:
                db.execute("ROLLBACK")
                return False
            db.execute(
                """INSERT INTO llm_usage_daily(day_key, calls, backfill_calls, prompt_tokens, completion_tokens, total_tokens, updated_at)
                   VALUES(?, 1, ?, 0, 0, 0, ?)
                   ON CONFLICT(day_key) DO UPDATE SET
                     calls = llm_usage_daily.calls + 1,
                     backfill_calls = llm_usage_daily.backfill_calls + excluded.backfill_calls,
                     updated_at = excluded.updated_at""",
                (dk, bf_inc, now),
            )
            db.execute("COMMIT")
            return True
        except Exception:
            try:
                if db.in_transaction:
                    db.execute("ROLLBACK")
            except Exception:
                pass
            raise
        finally:
            db.close()

    def reserve_llm_backfill_call(self, *, daily_call_cap: int, day_key: str = "") -> bool:
        """Atomically reserve one LLM backfill call slot inside a BEGIN IMMEDIATE SQLite transaction."""
        return self.reserve_llm_call(daily_call_cap=daily_call_cap, is_backfill=True, day_key=day_key)

    def record_llm_usage(
        self,
        *,
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
        total_tokens: int = 0,
        is_backfill: bool = False,
        count_call: bool = True,
        day_key: str = "",
    ) -> None:
        dk = day_key or datetime.now(timezone.utc).strftime("%Y-%m-%d")
        now = utc_now()
        pt = max(0, int(prompt_tokens))
        ct = max(0, int(completion_tokens))
        tt = max(pt + ct, int(total_tokens))
        call_inc = 1 if count_call else 0
        bf = 1 if (count_call and is_backfill) else 0
        with self.connection() as db:
            db.execute(
                """INSERT INTO llm_usage_daily(day_key, calls, backfill_calls, prompt_tokens, completion_tokens, total_tokens, updated_at)
                   VALUES(?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(day_key) DO UPDATE SET
                     calls = llm_usage_daily.calls + excluded.calls,
                     backfill_calls = llm_usage_daily.backfill_calls + excluded.backfill_calls,
                     prompt_tokens = llm_usage_daily.prompt_tokens + excluded.prompt_tokens,
                     completion_tokens = llm_usage_daily.completion_tokens + excluded.completion_tokens,
                     total_tokens = llm_usage_daily.total_tokens + excluded.total_tokens,
                     updated_at = excluded.updated_at""",
                (dk, call_inc, bf, pt, ct, tt, now),
            )

    def get_llm_usage_today(self, day_key: str = "") -> dict[str, Any]:
        dk = day_key or datetime.now(timezone.utc).strftime("%Y-%m-%d")
        with self.connection() as db:
            row = db.execute("SELECT * FROM llm_usage_daily WHERE day_key=?", (dk,)).fetchone()
        if not row:
            return {
                "day_key": dk,
                "calls": 0,
                "backfill_calls": 0,
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "total_tokens": 0,
            }
        return dict(row)

    def count_fallback_backlog(self, min_score: float = 4.5, max_attempts: int = 2) -> int:
        """Count regular-signal fallback items still waiting for LLM analysis upgrade."""
        with self.connection() as db:
            row = db.execute(
                """SELECT COUNT(*) FROM items
                   WHERE json_extract(analysis_json, '$.analysis_mode') = 'fallback'
                     AND source_type NOT IN ('hunter_github', 'hunter_web', 'webpage_watch')
                     AND score >= ?
                     AND COALESCE(CAST(json_extract(metadata, '$.backfill_attempts') AS INTEGER), 0) < ?""",
                (float(min_score), int(max_attempts)),
            ).fetchone()
        return int(row[0]) if row else 0

    def list_research_for_item(self, item_id: str, limit: int = 10) -> list[dict[str, Any]]:
        if not item_id:
            return []
        with self.connection() as db:
            rows = db.execute(
                "SELECT * FROM deep_research WHERE item_id=? ORDER BY created_at DESC LIMIT ?",
                (item_id, max(1, min(limit, 20))),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["citations"] = json.loads(d["citations_json"])
            except Exception:
                d["citations"] = []
            out.append(d)
        return out

    # ---------- Hunter & Candidate Sources ----------
    def record_hunter_run(self, hunt_id: str, started_at: str, finished_at: str, queries_used: int,
                          budget_max: int, stop_reason: str, candidates_found: int, errors: list[str]) -> None:
        with self.connection() as db:
            db.execute(
                """INSERT OR REPLACE INTO hunter_runs(hunt_id,started_at,finished_at,queries_used,budget_max,stop_reason,candidates_found,errors)
                   VALUES(?,?,?,?,?,?,?,?)""",
                (hunt_id, started_at, finished_at, queries_used, budget_max, stop_reason, candidates_found, json.dumps(errors, ensure_ascii=False)),
            )

    def upsert_candidate_source(
        self, name: str, url: str, source_kind: str, discovered_via: str, quality_score: float, quality_notes: str
    ) -> str:
        cid = "cand-" + hashlib.sha256(url.strip().lower().encode()).hexdigest()[:12]
        now = utc_now()
        with self.connection() as db:
            db.execute(
                """INSERT INTO candidate_sources(candidate_id,name,url,source_kind,discovered_via,quality_score,quality_notes,status,discovered_at,updated_at)
                   VALUES(?,?,?,?,?,?,?,'candidate',?,?)
                   ON CONFLICT(url) DO UPDATE SET
                     quality_score=MAX(candidate_sources.quality_score, excluded.quality_score),
                     quality_notes=excluded.quality_notes,
                     updated_at=excluded.updated_at""",
                (cid, name[:200], url.strip()[:2000], source_kind, discovered_via[:200], float(quality_score), quality_notes[:500], now, now),
            )
        return cid

    def list_candidate_sources(self, status: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        with self.connection() as db:
            if status:
                rows = db.execute(
                    "SELECT * FROM candidate_sources WHERE status=? ORDER BY quality_score DESC, updated_at DESC LIMIT ?",
                    (status, limit),
                ).fetchall()
            else:
                rows = db.execute(
                    "SELECT * FROM candidate_sources ORDER BY quality_score DESC, updated_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [dict(r) for r in rows]

    def update_candidate_status(self, candidate_id: str, status: str) -> bool:
        if status not in {"candidate", "approved", "rejected"}:
            raise ValueError("Invalid candidate status")
        with self.connection() as db:
            cur = db.execute(
                "UPDATE candidate_sources SET status=?, updated_at=? WHERE candidate_id=?",
                (status, utc_now(), candidate_id),
            )
            return cur.rowcount > 0

    # ---------- Deep Research ----------
    def save_deep_research(self, topic: str, report_markdown: str, citations: list[dict[str, Any]], item_id: str = "") -> str:
        rid = "res-" + uuid.uuid4().hex[:12]
        with self.connection() as db:
            db.execute(
                """INSERT INTO deep_research(research_id,item_id,topic,report_markdown,citations_json,created_at)
                   VALUES(?,?,?,?,?,?)""",
                (rid, item_id, topic[:300], report_markdown, json.dumps(citations, ensure_ascii=False), utc_now()),
            )
        return rid

    def list_deep_research(self, limit: int = 20) -> list[dict[str, Any]]:
        with self.connection() as db:
            rows = db.execute("SELECT * FROM deep_research ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["citations"] = json.loads(d["citations_json"])
            except Exception:
                d["citations"] = []
            out.append(d)
        return out

    # ---------- Runs & Stats ----------
    def record_run(self, run_id: str, started_at: str, finished_at: str, fetched: int,
                   new_items: int, delivered: int, errors: list[str]) -> None:
        with self.connection() as db:
            db.execute(
                "INSERT OR REPLACE INTO runs(run_id,started_at,finished_at,fetched,new_items,delivered,errors) VALUES(?,?,?,?,?,?,?)",
                (run_id, started_at, finished_at, fetched, new_items, delivered, json.dumps(errors, ensure_ascii=False)),
            )

    def recent_runs(self, limit: int = 20) -> list[dict[str, Any]]:
        with self.connection() as db:
            rows = db.execute("SELECT * FROM runs ORDER BY started_at DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["errors"] = json.loads(d["errors"])
            except Exception:
                d["errors"] = []
            out.append(d)
        return out

    # ---------- Read / Unread State, Source Health & Backfill ----------
    def mark_items_read(self, item_ids: list[str], *, is_read: bool = True) -> int:
        clean_ids = [str(i).strip() for i in item_ids if str(i).strip()]
        if not clean_ids:
            return 0
        now = utc_now()
        affected = 0
        with self.connection() as db:
            for iid in clean_ids:
                if is_read:
                    if not db.execute("SELECT 1 FROM items WHERE item_id=?", (iid,)).fetchone():
                        continue
                    cur = db.execute(
                        "INSERT INTO read_items(item_id, read_at) VALUES(?, ?) ON CONFLICT(item_id) DO UPDATE SET read_at=excluded.read_at",
                        (iid, now),
                    )
                    affected += max(0, cur.rowcount)
                else:
                    cur = db.execute("DELETE FROM read_items WHERE item_id=?", (iid,))
                    affected += max(0, cur.rowcount)
        return affected

    def read_item_ids(self) -> set[str]:
        with self.connection() as db:
            rows = db.execute("SELECT item_id FROM read_items").fetchall()
        return {str(r["item_id"]) for r in rows}

    def record_source_health(
        self,
        source_name: str,
        source_kind: str,
        *,
        status: str,
        fetched: int = 0,
        new_items: int = 0,
        error: str = "",
        latency_ms: int = 0,
        disabled_reason: str = "",
    ) -> None:
        now = utc_now()
        source_name = source_name[:200]
        with self.connection() as db:
            existing = db.execute(
                "SELECT consecutive_failures, last_success_at, total_runs, success_runs FROM source_health WHERE source_name=?",
                (source_name,),
            ).fetchone()
            prev_fails = int(existing["consecutive_failures"]) if existing else 0
            prev_ok = str(existing["last_success_at"]) if existing else ""
            prev_total = int(existing["total_runs"]) if existing else 0
            prev_succ = int(existing["success_runs"]) if existing else 0
            if status == "error":
                fails = prev_fails + 1
                last_ok = prev_ok
                succ = prev_succ
            elif status == "degraded":
                fails = max(1, prev_fails + 1)
                last_ok = now if int(fetched) > 0 else prev_ok
                succ = prev_succ
            else:
                fails = 0
                last_ok = now
                succ = prev_succ + 1
            total = prev_total + 1
            db.execute(
                """INSERT INTO source_health(
                       source_name, source_kind, status, last_run_at, last_success_at,
                       last_fetched, last_new, consecutive_failures, total_runs, success_runs,
                       last_latency_ms, disabled_reason, last_error, updated_at
                   ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(source_name) DO UPDATE SET
                     source_kind=excluded.source_kind,
                     status=excluded.status,
                     last_run_at=excluded.last_run_at,
                     last_success_at=excluded.last_success_at,
                     last_fetched=excluded.last_fetched,
                     last_new=excluded.last_new,
                     consecutive_failures=excluded.consecutive_failures,
                     total_runs=excluded.total_runs,
                     success_runs=excluded.success_runs,
                     last_latency_ms=excluded.last_latency_ms,
                     disabled_reason=excluded.disabled_reason,
                     last_error=excluded.last_error,
                     updated_at=excluded.updated_at""",
                (
                    source_name,
                    source_kind[:60],
                    status,
                    now,
                    last_ok,
                    int(fetched),
                    int(new_items),
                    fails,
                    total,
                    succ,
                    max(0, int(latency_ms)),
                    disabled_reason[:240],
                    error[:500],
                    now,
                ),
            )

    def list_source_health(self) -> list[dict[str, Any]]:
        with self.connection() as db:
            rows = db.execute(
                "SELECT * FROM source_health ORDER BY consecutive_failures DESC, updated_at DESC"
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            tot = int(d.get("total_runs") or 0)
            succ = int(d.get("success_runs") or 0)
            d["success_rate"] = round((succ / tot) * 100.0, 1) if tot > 0 else (100.0 if d.get("status") in {"ok", "empty"} else 0.0)
            out.append(d)
        return out

    def list_fallback_backfill_candidates(
        self,
        limit: int = 6,
        min_score: float = 4.5,
        max_attempts: int = 2,
    ) -> list[Item]:
        """Return highest-value regular-signal fallback items eligible for automatic LLM upgrade."""
        with self.connection() as db:
            rows = db.execute(
                """SELECT * FROM items
                   WHERE json_extract(analysis_json, '$.analysis_mode') = 'fallback'
                     AND source_type NOT IN ('hunter_github', 'hunter_web', 'webpage_watch')
                     AND score >= ?
                     AND COALESCE(CAST(json_extract(metadata, '$.backfill_attempts') AS INTEGER), 0) < ?
                   ORDER BY
                     CASE priority_tier WHEN 'P0' THEN 0 WHEN 'P1' THEN 1 ELSE 2 END ASC,
                     score DESC,
                     collected_at DESC
                   LIMIT ?""",
                (float(min_score), int(max_attempts), max(1, min(limit, 40))),
            ).fetchall()
        return [Item.from_record(dict(r)) for r in rows]

    def outbox_aggregate_summary(self) -> dict[str, Any]:
        """Full-table SQL aggregation over delivery_outbox separating external push vs local archive."""
        by_status: dict[str, int] = {}
        external_channels = {"ntfy", "apprise", "webhook"}
        external_counts = {"sent": 0, "suppressed_rate_limit": 0, "suppressed_dnd": 0, "pending": 0, "dead_letter": 0}
        archive_counts = {"sent": 0, "pending": 0, "dead_letter": 0}
        reconciliation: dict[str, dict[str, int]] = {
            "P0": {"sent": 0, "suppressed_rate_limit": 0, "suppressed_dnd": 0, "pending": 0, "dead_letter": 0},
            "P1": {"sent": 0, "suppressed_rate_limit": 0, "suppressed_dnd": 0, "pending": 0, "dead_letter": 0},
            "P2": {"sent": 0, "suppressed_rate_limit": 0, "suppressed_dnd": 0, "pending": 0, "dead_letter": 0},
        }
        with self.connection() as db:
            rows = db.execute(
                "SELECT channel, priority_tier, status, COUNT(*) AS cnt FROM delivery_outbox GROUP BY channel, priority_tier, status"
            ).fetchall()
        for r in rows:
            ch = str(r["channel"] or "")
            tier = str(r["priority_tier"] or "P2")
            st = str(r["status"] or "pending")
            cnt = int(r["cnt"] or 0)
            by_status[st] = by_status.get(st, 0) + cnt
            if ch in external_channels:
                if st in external_counts:
                    external_counts[st] += cnt
                else:
                    external_counts["pending"] += cnt
                if tier in reconciliation:
                    if st in {"sent", "suppressed_rate_limit", "suppressed_dnd", "dead_letter"}:
                        reconciliation[tier][st] += cnt
                    else:
                        reconciliation[tier]["pending"] += cnt
            else:
                if st == "sent":
                    archive_counts["sent"] += cnt
                elif st == "dead_letter":
                    archive_counts["dead_letter"] += cnt
                else:
                    archive_counts["pending"] += cnt
        return {
            "by_status": by_status,
            "external": external_counts,
            "archive": archive_counts,
            "reconciliation": reconciliation,
        }

    def runs_aggregate_summary(self) -> dict[str, int]:
        """Full-table SQL aggregation over runs (zero row-cap truncation)."""
        with self.connection() as db:
            row = db.execute(
                """SELECT COUNT(*) AS total_runs,
                          COALESCE(SUM(fetched), 0) AS total_fetched,
                          COALESCE(SUM(new_items), 0) AS total_new,
                          COALESCE(SUM(delivered), 0) AS total_delivered
                   FROM runs"""
            ).fetchone()
        return {
            "total_runs": int(row["total_runs"] or 0),
            "total_fetched": int(row["total_fetched"] or 0),
            "total_new": int(row["total_new"] or 0),
            "total_delivered": int(row["total_delivered"] or 0),
        }

    def candidates_aggregate_summary(self) -> dict[str, int]:
        """Full-table SQL aggregation over candidate_sources (zero row-cap truncation)."""
        with self.connection() as db:
            row = db.execute(
                """SELECT COUNT(*) AS total,
                          COALESCE(SUM(CASE WHEN status='candidate' THEN 1 ELSE 0 END), 0) AS pending,
                          COALESCE(SUM(CASE WHEN status='approved' THEN 1 ELSE 0 END), 0) AS approved,
                          COALESCE(SUM(CASE WHEN status='rejected' THEN 1 ELSE 0 END), 0) AS rejected
                   FROM candidate_sources"""
            ).fetchone()
        return {
            "total": int(row["total"] or 0),
            "pending": int(row["pending"] or 0),
            "approved": int(row["approved"] or 0),
            "rejected": int(row["rejected"] or 0),
        }

    def watches_aggregate_summary(self) -> dict[str, int]:
        """Full-table SQL aggregation over webpage_snapshots (zero row-cap truncation)."""
        with self.connection() as db:
            row = db.execute(
                """SELECT COUNT(DISTINCT watch_id) AS watches_total,
                          COALESCE(SUM(CASE WHEN diff_summary NOT IN ('', '[initial baseline]', '(baseline captured)') THEN 1 ELSE 0 END), 0) AS watches_diffs
                   FROM webpage_snapshots"""
            ).fetchone()
        total = int(row["watches_total"] or 0)
        return {
            "watches_total": total,
            "watches_baseline": total,
            "watches_diffs": int(row["watches_diffs"] or 0),
        }

    def stats(self) -> dict[str, int]:
        with self.connection() as db:
            return {
                "items": int(db.execute("SELECT COUNT(*) FROM items").fetchone()[0]),
                "event_clusters": int(db.execute("SELECT COUNT(*) FROM event_clusters").fetchone()[0]),
                "deliveries": int(db.execute("SELECT COUNT(*) FROM deliveries").fetchone()[0]),
                "outbox_pending": int(db.execute("SELECT COUNT(*) FROM delivery_outbox WHERE status IN ('pending','retry_wait','suppressed_dnd','suppressed_rate_limit')").fetchone()[0]),
                "outbox_sent": int(db.execute("SELECT COUNT(*) FROM delivery_outbox WHERE status='sent'").fetchone()[0]),
                "outbox_dead_letter": int(db.execute("SELECT COUNT(*) FROM delivery_outbox WHERE status='dead_letter'").fetchone()[0]),
                "feedback": int(db.execute("SELECT COUNT(*) FROM feedback").fetchone()[0]),
                "webpage_watches": int(db.execute("SELECT COUNT(DISTINCT watch_id) FROM webpage_snapshots").fetchone()[0]),
                "candidate_sources": int(db.execute("SELECT COUNT(*) FROM candidate_sources").fetchone()[0]),
                "dynamic_sources_active": int(db.execute("SELECT COUNT(*) FROM dynamic_sources WHERE status='active'").fetchone()[0]),
                "deep_research": int(db.execute("SELECT COUNT(*) FROM deep_research").fetchone()[0]),
                "runs": int(db.execute("SELECT COUNT(*) FROM runs").fetchone()[0]),
            }

    def backup_to(self, dest_path: str | Path) -> Path:
        dest = Path(dest_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.path) as src, sqlite3.connect(dest) as dst:
            src.backup(dst)
        return dest

    def export_public_snapshot(self, dest_path: str | Path) -> Path:
        """Atomically export a scrubbed, public-only DELETE-journal-mode SQLite snapshot.

        Unlike copying the live admin database via SQLite backup(), this builder creates a
        brand-new SQLite database containing ONLY pre-approved, scrubbed public rows:
        - Public items only (excluding legacy, baseline, and admin-muted sources/keywords),
          with content="" (zero raw scraped bodies), allowlisted metadata (change_type &
          safe evidence_sources only), and allowlisted epistemic analysis_json.
        - Referenced event_clusters, sanitized public briefings (safe markdown rebuilt from
          public items, delivered_channels=[]), active non-muted dynamic_sources, and
          built-in saved_lenses.
        - ZERO rows exported for private/operational tables (user_profiles, feedback,
          read_items, deliveries, delivery_outbox, runs, llm_usage_daily, mobile_pair_codes,
          mobile_sessions, voice_broadcasts, deep_research, webpage_snapshots, hunter_runs,
          candidate_sources, source_health, backup_audits, scheduler_state).
        """
        import os as _os
        import tempfile as _tempfile
        from .analytics import classify_item_dimensions
        from .models import UserProfile
        from .public_web import (
            PUBLIC_ALLOWED_ITEM_KINDS,
            _is_item_muted_by_profile,
            _safe_url,
            _sanitize_public_analysis,
            sanitize_public_brief,
        )

        def _scrub_evidence_map(raw_map: Any) -> dict[str, dict[str, str]]:
            if not isinstance(raw_map, dict):
                return {}
            out: dict[str, dict[str, str]] = {}
            for sid, meta in list(raw_map.items())[:16]:
                if not isinstance(meta, dict):
                    continue
                su = _safe_url(meta.get("url"))
                if not su:
                    continue
                out[str(sid)[:16]] = {
                    "source": str(meta.get("source") or "")[:120],
                    "title": str(meta.get("title") or "")[:240],
                    "url": su,
                }
            return out

        from .config import default_profile_topics

        canonical_topic_ids = {t.id.strip().lower() for t in default_profile_topics()}

        # Fail-closed: union muted_sources, muted_keywords & private custom topic IDs across ALL stored admin profiles.
        # If any profile row cannot be parsed, abort export so mute filters can never be silently bypassed.
        muted_sources: list[str] = []
        muted_keywords: list[str] = []
        private_topic_tokens: set[str] = set()
        with self.connection() as src_db:
            prof_rows = src_db.execute("SELECT profile_name, profile_json FROM user_profiles").fetchall()
            for prow in prof_rows:
                try:
                    pobj = UserProfile.model_validate_json(prow["profile_json"])
                except Exception as exc:
                    raise RuntimeError(
                        f"Refusing public snapshot export: failed to parse profile {prow['profile_name']!r}: {type(exc).__name__}"
                    ) from exc
                muted_sources.extend(pobj.muted_sources)
                muted_keywords.extend(pobj.muted_keywords)
                for topic in pobj.topics:
                    tid = str(topic.id or "").strip().lower()
                    tname = str(topic.name or "").strip().lower()
                    if tid and tid not in canonical_topic_ids:
                        private_topic_tokens.add(tid)
                        if tname:
                            private_topic_tokens.add(tname)
        blocked_tag_tokens = private_topic_tokens | {k.strip().lower() for k in muted_keywords if k.strip()}

        def _scrub_tags(raw_tags: Any, limit: int = 12) -> list[str]:
            out_t: list[str] = []
            for t in raw_tags or []:
                s = str(t)[:60].strip()
                if not s:
                    continue
                if s.lower() in blocked_tag_tokens:
                    continue
                out_t.append(s)
                if len(out_t) >= limit:
                    break
            return out_t

        def _scrub_public_item(item: Item) -> Item:
            raw_meta = item.metadata if isinstance(item.metadata, dict) else {}
            pub_meta: dict[str, Any] = {}
            ct = str(raw_meta.get("change_type") or "").strip().lower()
            if ct in {"diff", "baseline"}:
                pub_meta["change_type"] = ct
            gh_stream = str(raw_meta.get("github_stream") or "").strip().lower()
            if gh_stream in {"commit", "release"}:
                pub_meta["github_stream"] = gh_stream
                for gk, gmax in (("repo", 160), ("branch", 120), ("short_sha", 16), ("tag", 80)):
                    gv = str(raw_meta.get(gk) or "").strip()
                    if gv:
                        pub_meta[gk] = gv[:gmax]
                if "is_default_branch" in raw_meta:
                    pub_meta["is_default_branch"] = bool(raw_meta.get("is_default_branch"))
                if "release_available" in raw_meta:
                    pub_meta["release_available"] = bool(raw_meta.get("release_available"))
                if "is_prerelease" in raw_meta:
                    pub_meta["is_prerelease"] = bool(raw_meta.get("is_prerelease"))
                if "upgrade_ready" in raw_meta:
                    pub_meta["upgrade_ready"] = bool(raw_meta.get("upgrade_ready")) and not bool(raw_meta.get("is_prerelease", False))
            ev_meta = _scrub_evidence_map(raw_meta.get("evidence_sources"))
            if ev_meta:
                pub_meta["evidence_sources"] = ev_meta

            raw_a = item.analysis if isinstance(item.analysis, dict) else {}
            pub_a = _sanitize_public_analysis(raw_a)
            pub_a["analysis_mode"] = str(raw_a.get("analysis_mode") or "fallback")
            cred = raw_a.get("source_credibility")
            if isinstance(cred, (int, float)) and not isinstance(cred, bool):
                pub_a["source_credibility"] = round(float(cred), 3)
            if isinstance(raw_a.get("topic_tags"), list):
                pub_a["topic_tags"] = _scrub_tags(raw_a["topic_tags"], limit=10)
            if raw_a.get("event_key"):
                pub_a["event_key"] = str(raw_a["event_key"])[:120]
            ev_src = _scrub_evidence_map(raw_a.get("evidence_sources") or raw_a.get("evidence_map"))
            if ev_src:
                pub_a["evidence_sources"] = ev_src
                pub_a["evidence_map"] = ev_src

            return Item(
                item_id=item.item_id,
                source=item.source,
                source_type=item.source_type,
                title=item.title,
                url=_safe_url(item.url),
                content="",
                published_at=item.published_at,
                collected_at=item.collected_at,
                tags=_scrub_tags(item.tags, limit=12),
                metadata=pub_meta,
                score=float(item.score or 0.0),
                priority_tier=item.priority_tier,
                cluster_id=item.cluster_id,
                summary=str(item.summary or "")[:1200],
                analysis=pub_a,
            )

        filter_prof = UserProfile(
            profile_name="argus-public-filter",
            topics=[],
            muted_sources=list(dict.fromkeys(muted_sources)),
            muted_keywords=list(dict.fromkeys(muted_keywords)),
        )
        muted_src_lower = {s.strip().lower() for s in filter_prof.muted_sources if s.strip()}

        all_src_items = self.all_items()
        pub_items: list[Item] = []
        pub_items_by_id: dict[str, tuple[Item, dict[str, Any]]] = {}
        pub_cluster_ids: set[str] = set()
        for it in all_src_items:
            dims = classify_item_dimensions(it, [])
            if dims["item_kind"] not in PUBLIC_ALLOWED_ITEM_KINDS:
                continue
            if dims["analysis_mode"] == "legacy":
                continue
            ms, mk = _is_item_muted_by_profile(it, filter_prof)
            if ms or mk:
                continue
            scrubbed = _scrub_public_item(it)
            scrubbed_dims = classify_item_dimensions(scrubbed, [])
            pub_items.append(scrubbed)
            pub_items_by_id[scrubbed.item_id] = (scrubbed, scrubbed_dims)
            if scrubbed.cluster_id:
                pub_cluster_ids.add(scrubbed.cluster_id)

        pub_item_ids = set(pub_items_by_id.keys())

        # Collect approved clusters, briefings, active dynamic sources, and built-in lenses from source DB
        with self.connection() as src_db:
            cluster_rows = src_db.execute("SELECT * FROM event_clusters").fetchall()
            brief_rows = self.list_briefings(limit=100)
            dyn_rows = src_db.execute(
                "SELECT source_id, candidate_id, kind, name, url, repo, tags, status, last_verified_at, created_at, updated_at "
                "FROM dynamic_sources WHERE status = 'active'"
            ).fetchall()
            lens_rows = src_db.execute(
                "SELECT lens_id, name, description, criteria_json, voice_auto_broadcast, is_builtin, created_at, updated_at "
                "FROM saved_lenses WHERE is_builtin = 1"
            ).fetchall()

        dest = Path(dest_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = _tempfile.mkstemp(prefix=".argus-pub-", suffix=".sqlite3", dir=str(dest.parent))
        _os.close(fd)
        tmp_path = Path(tmp_name)
        try:
            pub_store = Store(tmp_path)
            for it in pub_items:
                pub_store.upsert_item(it)

            with pub_store.connection() as dst_db:
                for crow in cluster_rows:
                    if str(crow["cluster_id"] or "") not in pub_cluster_ids:
                        continue
                    try:
                        raw_ctags = json.loads(crow["tags"] or "[]")
                    except json.JSONDecodeError:
                        raw_ctags = []
                    clean_ctags = json.dumps(_scrub_tags(raw_ctags, limit=12), ensure_ascii=False)
                    dst_db.execute(
                        """
                        INSERT OR REPLACE INTO event_clusters(
                            cluster_id, event_key, title, first_seen_at, last_seen_at,
                            item_count, max_score, tags, summary
                        ) VALUES(?,?,?,?,?,?,?,?,?)
                        """,
                        (
                            crow["cluster_id"],
                            crow["event_key"],
                            crow["title"],
                            crow["first_seen_at"],
                            crow["last_seen_at"],
                            crow["item_count"],
                            crow["max_score"],
                            clean_ctags,
                            crow["summary"],
                        ),
                    )
                for brow in brief_rows:
                    san_b = sanitize_public_brief(
                        brow,
                        public_item_ids=pub_item_ids,
                        public_items_by_id=pub_items_by_id,
                    )
                    if san_b is None:
                        continue
                    dst_db.execute(
                        """
                        INSERT OR REPLACE INTO briefings(
                            brief_id, kind, window_key, title, markdown, sections_json,
                            item_ids_json, delivered_channels, language, created_at
                        ) VALUES(?,?,?,?,?,?,?,?,?,?)
                        """,
                        (
                            san_b["brief_id"],
                            san_b["kind"],
                            san_b["window_key"],
                            san_b["title"],
                            san_b["markdown"],
                            json.dumps(san_b["sections"], ensure_ascii=False),
                            json.dumps(san_b["item_ids"], ensure_ascii=False),
                            "[]",
                            san_b["language"],
                            san_b["created_at"],
                        ),
                    )
                for drow in dyn_rows:
                    dname = str(drow["name"] or "").strip()
                    if dname.lower() in muted_src_lower:
                        continue
                    dst_db.execute(
                        """
                        INSERT OR REPLACE INTO dynamic_sources(
                            source_id, candidate_id, kind, name, url, repo, tags, status,
                            last_error, last_verified_at, created_at, updated_at
                        ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                        """,
                        (
                            drow["source_id"],
                            drow["candidate_id"],
                            drow["kind"],
                            dname,
                            _safe_url(drow["url"]),
                            drow["repo"],
                            drow["tags"],
                            "active",
                            "",
                            drow["last_verified_at"],
                            drow["created_at"],
                            drow["updated_at"],
                        ),
                    )
                for lrow in lens_rows:
                    dst_db.execute(
                        """
                        INSERT OR REPLACE INTO saved_lenses(
                            lens_id, name, description, criteria_json, voice_auto_broadcast,
                            is_builtin, created_at, updated_at
                        ) VALUES(?,?,?,?,?,?,?,?)
                        """,
                        (
                            lrow["lens_id"],
                            lrow["name"],
                            lrow["description"],
                            lrow["criteria_json"],
                            0,
                            1,
                            lrow["created_at"],
                            lrow["updated_at"],
                        ),
                    )

            # Convert to self-contained DELETE journal mode so 0555/ReadOnlyPaths readers never need -wal/-shm
            fin = sqlite3.connect(tmp_path)
            try:
                fin.execute("PRAGMA journal_mode = DELETE")
                fin.commit()
            finally:
                fin.close()

            for suf in ("-wal", "-shm", "-journal"):
                side = Path(f"{tmp_path}{suf}")
                if side.exists():
                    side.unlink(missing_ok=True)
            _os.chmod(tmp_path, 0o640)
            _os.replace(tmp_path, dest)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise
        return dest

    def backup_and_verify(self, backup_dir: str | Path, *, keep_count: int = 14) -> dict[str, Any]:
        """Run online SQLite backup, execute real PRAGMA integrity_check + row parity restore drill, and prune old copies."""
        bdir = Path(backup_dir)
        bdir.mkdir(parents=True, exist_ok=True)
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        audit_id = "bkp-" + uuid.uuid4().hex[:10]
        dest = bdir / f"argus-backup-{ts}-{audit_id[4:10]}.sqlite3"
        now = utc_now()
        err = ""
        integrity_ok = False
        v_items = 0
        v_clusters = 0
        v_outbox = 0
        size_bytes = 0
        try:
            with self.connection() as live_db:
                live_items = int(live_db.execute("SELECT COUNT(*) FROM items").fetchone()[0])
            self.backup_to(dest)
            size_bytes = dest.stat().st_size
            # Restore verification drill: open backup strictly read-only and verify integrity + row parity
            with sqlite3.connect(f"file:{dest.resolve()}?mode=ro", uri=True) as chk:
                ic = chk.execute("PRAGMA integrity_check").fetchone()
                ic_ok = bool(ic and str(ic[0]).lower() == "ok")
                v_items = int(chk.execute("SELECT COUNT(*) FROM items").fetchone()[0])
                v_clusters = int(chk.execute("SELECT COUNT(*) FROM event_clusters").fetchone()[0])
                v_outbox = int(chk.execute("SELECT COUNT(*) FROM delivery_outbox").fetchone()[0])
            if not ic_ok:
                integrity_ok = False
                err = f"integrity_check failed: {ic}"
            elif v_items < live_items:
                integrity_ok = False
                err = f"row parity mismatch: backup={v_items} < live={live_items}"
            else:
                integrity_ok = True

            if integrity_ok:
                # ONLY prune rolling backups AFTER the newly created backup passed full integrity verification
                backups = sorted(bdir.glob("argus-backup-*.sqlite3"), key=lambda p: p.name, reverse=True)
                for old in backups[max(3, int(keep_count)) :]:
                    try:
                        old.unlink()
                    except OSError:
                        pass
            else:
                # Quarantine failed copy so it never occupies a valid backup rotation slot
                try:
                    if dest.exists():
                        dest.rename(dest.with_suffix(".sqlite3.failed"))
                except OSError:
                    pass
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"[:400]
            integrity_ok = False
            try:
                if dest.exists():
                    dest.rename(dest.with_suffix(".sqlite3.failed"))
            except OSError:
                pass

        with self.connection() as db:
            db.execute(
                """INSERT INTO backup_audits(
                       audit_id, backup_path, size_bytes, integrity_ok,
                       verified_items, verified_clusters, verified_outbox, error, created_at
                   ) VALUES(?,?,?,?,?,?,?,?,?)""",
                (audit_id, str(dest), int(size_bytes), int(integrity_ok), v_items, v_clusters, v_outbox, err, now),
            )
        return {
            "audit_id": audit_id,
            "backup_path": str(dest),
            "size_bytes": size_bytes,
            "integrity_ok": integrity_ok,
            "verified_items": v_items,
            "verified_clusters": v_clusters,
            "verified_outbox": v_outbox,
            "error": err,
            "created_at": now,
        }

    def list_backup_audits(self, limit: int = 15) -> list[dict[str, Any]]:
        with self.connection() as db:
            rows = db.execute(
                "SELECT * FROM backup_audits ORDER BY created_at DESC LIMIT ?",
                (max(1, min(limit, 50)),),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["integrity_ok"] = bool(d.get("integrity_ok"))
            out.append(d)
        return out

    # ---------- Briefings Archive ----------
    def save_briefing(
        self,
        *,
        kind: str,
        window_key: str,
        title: str,
        markdown: str,
        sections: list[dict[str, Any]],
        item_ids: list[str],
        delivered_channels: list[str] | None = None,
        language: str = "zh-CN",
        overall_synthesis: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        from .i18n import normalize_language

        eff_lang = normalize_language(language)
        brief_id = "brf-" + hashlib.sha256(f"{kind}|{window_key}".encode()).hexdigest()[:12]
        now = utc_now()
        with self.connection() as db:
            db.execute(
                """INSERT INTO briefings(
                       brief_id, kind, window_key, language, title, markdown, sections_json, overall_synthesis_json, item_ids_json, delivered_channels, created_at
                   ) VALUES(?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(window_key) DO UPDATE SET
                     language=excluded.language,
                     title=excluded.title,
                     markdown=excluded.markdown,
                     sections_json=excluded.sections_json,
                     overall_synthesis_json=excluded.overall_synthesis_json,
                     item_ids_json=excluded.item_ids_json,
                     delivered_channels=CASE WHEN excluded.delivered_channels <> '[]' THEN excluded.delivered_channels ELSE briefings.delivered_channels END,
                     created_at=excluded.created_at""",
                (
                    brief_id,
                    kind[:24],
                    window_key[:80],
                    eff_lang,
                    title[:200],
                    markdown,
                    json.dumps(sections, ensure_ascii=False),
                    json.dumps(overall_synthesis or {}, ensure_ascii=False),
                    json.dumps(item_ids, ensure_ascii=False),
                    json.dumps(delivered_channels or [], ensure_ascii=False),
                    now,
                ),
            )
            row = db.execute("SELECT * FROM briefings WHERE window_key=?", (window_key[:80],)).fetchone()
        return self._decode_briefing(dict(row))

    @staticmethod
    def _decode_briefing(d: dict[str, Any]) -> dict[str, Any]:
        from .i18n import normalize_language

        for src, dst in (("sections_json", "sections"), ("item_ids_json", "item_ids"), ("delivered_channels", "delivered_channels")):
            raw = d.pop(src, "[]") if src != dst else d.get(src, "[]")
            try:
                d[dst] = json.loads(raw) if isinstance(raw, str) else list(raw)
            except Exception:
                d[dst] = []
        raw_syn = d.pop("overall_synthesis_json", "{}")
        try:
            parsed_syn = json.loads(raw_syn) if isinstance(raw_syn, str) else (dict(raw_syn) if isinstance(raw_syn, dict) else {})
            d["overall_synthesis"] = parsed_syn if isinstance(parsed_syn, dict) else {}
        except Exception:
            d["overall_synthesis"] = {}
        d["language"] = normalize_language(d.get("language"))
        return d

    def has_briefing_window(self, window_key: str) -> bool:
        with self.connection() as db:
            return db.execute("SELECT 1 FROM briefings WHERE window_key=? LIMIT 1", (window_key[:80],)).fetchone() is not None

    def _enrich_briefing_channels(self, db: sqlite3.Connection, brief: dict[str, Any]) -> dict[str, Any]:
        """Reconcile stored delivered_channels with live sent delivery_outbox rows for delayed/retried brief pushes."""
        kind = str(brief.get("kind") or "daily")
        window_key = str(brief.get("window_key") or "")
        if not window_key:
            return brief
        keys: list[str] = []
        for ch in ("obsidian", "ntfy", "webhook", "apprise"):
            for tier in ("P1", "P2"):
                keys.append(hashlib.sha256(f"{ch}|digest|{kind}|{tier}|{window_key}".encode()).hexdigest())
        ph = ",".join("?" for _ in keys)
        rows = db.execute(
            f"SELECT DISTINCT channel FROM delivery_outbox WHERE status='sent' AND idempotency_key IN ({ph})",
            keys,
        ).fetchall()
        merged = set(brief.get("delivered_channels") or [])
        for r in rows:
            ch_name = str(r["channel"])
            merged.add("obsidian" if ch_name == "obsidian_brief" else ch_name)
        brief["delivered_channels"] = sorted(merged)
        return brief

    def list_briefings(
        self,
        *,
        kind: str | None = None,
        language: str | None = None,
        limit: int = 30,
    ) -> list[dict[str, Any]]:
        from .i18n import normalize_language

        clauses: list[str] = []
        params: list[Any] = []
        if kind:
            clauses.append("kind=?")
            params.append(kind)
        if language:
            clauses.append("language=?")
            params.append(normalize_language(language))
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(limit, 100)))
        with self.connection() as db:
            rows = db.execute(
                f"SELECT * FROM briefings {where_sql} ORDER BY created_at DESC LIMIT ?",
                params,
            ).fetchall()
            return [self._enrich_briefing_channels(db, self._decode_briefing(dict(r))) for r in rows]

    def get_briefing(self, brief_id: str) -> dict[str, Any] | None:
        with self.connection() as db:
            row = db.execute("SELECT * FROM briefings WHERE brief_id=?", (brief_id,)).fetchone()
            if not row:
                return None
            return self._enrich_briefing_channels(db, self._decode_briefing(dict(row)))

    # ---------- Scheduler State ----------
    @staticmethod
    def _is_iso_stale(iso_str: str, *, now_dt: datetime, stale_seconds: int) -> bool:
        try:
            dt = datetime.fromisoformat(str(iso_str or "").replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return (now_dt - dt).total_seconds() >= max(1, int(stale_seconds))
        except Exception:
            return True

    def claim_scheduler_window(self, job_name: str, window_key: str, *, stale_seconds: int = 1800) -> bool:
        """Atomically claim a (job_name, window_key) execution slot with stale-lease crash recovery."""
        now_dt = datetime.now(timezone.utc)
        now = now_dt.replace(microsecond=0).isoformat()
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT last_window_key, status, updated_at FROM scheduler_state WHERE job_name=?",
                (job_name[:60],),
            ).fetchone()
            if row:
                cur_status = str(row["status"])
                cur_wkey = str(row["last_window_key"])
                if cur_status == "ok" and cur_wkey == window_key[:80]:
                    return False
                if cur_status == "running" and not self._is_iso_stale(
                    str(row["updated_at"] or ""), now_dt=now_dt, stale_seconds=stale_seconds
                ):
                    return False
            db.execute(
                """INSERT INTO scheduler_state(job_name, last_run_at, last_window_key, status, summary, last_error, updated_at)
                   VALUES(?,?,?,'running','正在执行...','',?)
                   ON CONFLICT(job_name) DO UPDATE SET
                     last_run_at=excluded.last_run_at,
                     last_window_key=excluded.last_window_key,
                     status='running',
                     summary='正在执行...',
                     last_error='',
                     updated_at=excluded.updated_at""",
                (job_name[:60], now, window_key[:80], now),
            )
            return True

    def finish_scheduler_window(
        self,
        job_name: str,
        *,
        window_key: str,
        ok: bool,
        summary: str = "",
        error: str = "",
    ) -> bool:
        """Conditionally finalize a claimed window; on failure clear lock so subsequent ticks can safely retry."""
        now = utc_now()
        with self.connection() as db:
            cur = db.execute(
                """UPDATE scheduler_state
                   SET status=?, summary=?, last_error=?,
                       last_window_key=CASE WHEN ? THEN ? ELSE '' END,
                       updated_at=?
                   WHERE job_name=? AND last_window_key=?""",
                (
                    "ok" if ok else "error",
                    summary[:300],
                    error[:500],
                    1 if ok else 0,
                    window_key[:80],
                    now,
                    job_name[:60],
                    window_key[:80],
                ),
            )
            return cur.rowcount > 0

    def record_scheduler_job(
        self,
        job_name: str,
        *,
        window_key: str = "",
        status: str = "ok",
        summary: str = "",
        error: str = "",
    ) -> None:
        now = utc_now()
        with self.connection() as db:
            db.execute(
                """INSERT INTO scheduler_state(job_name, last_run_at, last_window_key, status, summary, last_error, updated_at)
                   VALUES(?,?,?,?,?,?,?)
                   ON CONFLICT(job_name) DO UPDATE SET
                     last_run_at=excluded.last_run_at,
                     last_window_key=CASE WHEN excluded.last_window_key <> '' THEN excluded.last_window_key ELSE scheduler_state.last_window_key END,
                     status=excluded.status,
                     summary=excluded.summary,
                     last_error=excluded.last_error,
                     updated_at=excluded.updated_at""",
                (job_name[:60], now, window_key[:80], status[:24], summary[:300], error[:500], now),
            )

    def get_scheduler_job(self, job_name: str) -> dict[str, Any] | None:
        with self.connection() as db:
            row = db.execute("SELECT * FROM scheduler_state WHERE job_name=?", (job_name,)).fetchone()
        return dict(row) if row else None

    def list_scheduler_jobs(self) -> list[dict[str, Any]]:
        with self.connection() as db:
            rows = db.execute("SELECT * FROM scheduler_state ORDER BY job_name ASC").fetchall()
        return [dict(r) for r in rows]

    # ---------- Safe Legacy Archive & Cleanup ----------
    def archive_legacy_items(self, archive_dir: str | Path, *, older_than_minutes: int = 0) -> dict[str, Any]:
        """Export strictly legacy unanalyzed rows to a unique, exclusive, read-back-verified JSONL before deleting."""
        import os

        adir = Path(archive_dir)
        adir.mkdir(parents=True, exist_ok=True)
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        out_path = adir / f"legacy-items-{ts}-{uuid.uuid4().hex[:6]}.jsonl"
        legacy_where = (
            "(analysis_json IN ('', '{}') OR ("
            "json_extract(analysis_json, '$.analysis_mode') IS NULL "
            "AND json_extract(analysis_json, '$.chinese_title') IS NULL "
            "AND json_extract(analysis_json, '$.summary_zh') IS NULL))"
        )
        cutoff_iso = (
            (datetime.now(timezone.utc) - timedelta(minutes=max(0, older_than_minutes))).replace(microsecond=0).isoformat()
            if older_than_minutes > 0
            else ""
        )
        with self.connection() as db:
            if cutoff_iso:
                rows = db.execute(f"SELECT * FROM items WHERE {legacy_where} AND collected_at <= ?", (cutoff_iso,)).fetchall()
            else:
                rows = db.execute(f"SELECT * FROM items WHERE {legacy_where}").fetchall()
            if not rows:
                return {"archived_count": 0, "archive_path": ""}
            written = 0
            with out_path.open("x", encoding="utf-8") as fh:
                for r in rows:
                    fh.write(json.dumps(dict(r), ensure_ascii=False) + "\n")
                    written += 1
                fh.flush()
                os.fsync(fh.fileno())
            if written != len(rows) or not out_path.is_file() or out_path.stat().st_size == 0:
                raise RuntimeError("Legacy JSONL export verification failed; aborting deletion")
            # Disk read-back line verification before any DELETE executes
            verified_lines = sum(1 for ln in out_path.read_text(encoding="utf-8").splitlines() if ln.strip())
            if verified_lines != len(rows):
                raise RuntimeError(
                    f"Legacy JSONL read-back count mismatch ({verified_lines} != {len(rows)}); aborting deletion"
                )
            ids = [str(r["item_id"]) for r in rows]
            deleted = 0
            for i in range(0, len(ids), 200):
                batch = ids[i : i + 200]
                ph = ",".join("?" for _ in batch)
                # Re-check legacy predicate inside transaction so concurrently analyzed items are NEVER deleted
                cur = db.execute(f"DELETE FROM items WHERE item_id IN ({ph}) AND {legacy_where}", batch)
                deleted += cur.rowcount
                db.execute(
                    f"DELETE FROM items_fts WHERE item_id IN ({ph}) AND item_id NOT IN (SELECT item_id FROM items WHERE item_id IN ({ph}))",
                    batch + batch,
                )
        self.reconcile_cluster_counts()
        return {"archived_count": deleted, "archive_path": str(out_path)}

    # ---------- Saved Intelligence Lenses ----------
    _BUILTIN_LENSES: list[dict[str, Any]] = [
        {
            "lens_id": "lens-priority-today",
            "name": "今日必看 P0/P1",
            "description": "最近 24 小时高价值 P0/P1 常规情报（排除 B站噪声）",
            "criteria": {
                "scope": "signal",
                "tiers": ["P0", "P1"],
                "min_score": 6.5,
                "hours_ago": 24,
                "exclude_keywords": ["bilibili"],
            },
            "voice_auto_broadcast": True,
            "pinned": True,
            "is_builtin": True,
        },
        {
            "lens_id": "lens-frontier-labs",
            "name": "前沿大模型实验室",
            "description": "OpenAI / Anthropic / Google / DeepSeek / Qwen 核心发布与动向",
            "criteria": {
                "scope": "signal",
                "include_keywords": ["OpenAI", "Anthropic", "Claude", "Gemini", "DeepSeek", "Qwen", "GPT"],
                "min_score": 5.5,
            },
            "voice_auto_broadcast": False,
            "pinned": True,
            "is_builtin": True,
        },
        {
            "lens_id": "lens-coding-agents",
            "name": "Coding Agent & Harness",
            "description": "Claude Code / Codex / OpenHands / Cline / MCP / Harness 生态进展",
            "criteria": {
                "scope": "signal",
                "include_keywords": ["agent", "harness", "codex", "claude code", "cline", "openhands", "cursor", "mcp"],
                "min_score": 5.0,
            },
            "voice_auto_broadcast": False,
            "pinned": True,
            "is_builtin": True,
        },
        {
            "lens_id": "lens-video-image",
            "name": "AI 视频与图像生成",
            "description": "ComfyUI / LTX-Video / Runway / Sora / Veo / Diffusion 视觉生成突破",
            "criteria": {
                "scope": "signal",
                "include_keywords": ["ComfyUI", "LTX", "Runway", "Sora", "Veo", "Flux", "video", "diffusion", "视频", "图像"],
            },
            "voice_auto_broadcast": False,
            "pinned": True,
            "is_builtin": True,
        },
        {
            "lens_id": "lens-inference-oss",
            "name": "推理引擎与开源大版本",
            "description": "vLLM / SGLang / Ollama / GitHub Release 与算力优化",
            "criteria": {
                "scope": "signal",
                "include_keywords": ["vLLM", "SGLang", "Ollama", "release", "开源", "推理", "GPU", "CUDA"],
                "min_score": 5.0,
            },
            "voice_auto_broadcast": False,
            "pinned": True,
            "is_builtin": True,
        },
        {
            "lens_id": "lens-pricing-policy",
            "name": "定价、政策与竞品异动",
            "description": "API 价格调整、服务条款、合规监管与网页哨兵变更",
            "criteria": {
                "scope": "active",
                "include_keywords": ["pricing", "price", "policy", "compliance", "定价", "调价", "政策", "合规", "竞品"],
            },
            "voice_auto_broadcast": False,
            "pinned": True,
            "is_builtin": True,
        },
    ]

    @staticmethod
    def _decode_lens(row: dict[str, Any]) -> dict[str, Any]:
        d = dict(row)
        raw_c = d.pop("criteria_json", "{}")
        try:
            d["criteria"] = json.loads(raw_c) if isinstance(raw_c, str) else dict(raw_c)
        except Exception:
            d["criteria"] = {}
        d["voice_auto_broadcast"] = bool(d.get("voice_auto_broadcast"))
        d["pinned"] = bool(d.get("pinned"))
        d["is_builtin"] = bool(d.get("is_builtin"))
        return d

    def ensure_default_lenses(self) -> None:
        now = utc_now()
        with self.connection() as db:
            cnt = int(db.execute("SELECT COUNT(*) FROM saved_lenses").fetchone()[0])
            if cnt > 0:
                return
            for preset in self._BUILTIN_LENSES:
                db.execute(
                    """INSERT OR IGNORE INTO saved_lenses(
                           lens_id, name, description, criteria_json, voice_auto_broadcast, pinned, is_builtin, created_at, updated_at
                       ) VALUES(?,?,?,?,?,?,?,?,?)""",
                    (
                        preset["lens_id"],
                        preset["name"],
                        preset["description"],
                        json.dumps(preset["criteria"], ensure_ascii=False),
                        1 if preset.get("voice_auto_broadcast") else 0,
                        1 if preset.get("pinned", True) else 0,
                        1,
                        now,
                        now,
                    ),
                )

    def list_lenses(self) -> list[dict[str, Any]]:
        if not self.read_only:
            self.ensure_default_lenses()
        with self.connection() as db:
            rows = db.execute(
                "SELECT * FROM saved_lenses ORDER BY voice_auto_broadcast DESC, pinned DESC, is_builtin ASC, updated_at DESC"
            ).fetchall()
        if not rows and self.read_only:
            return [
                {
                    "lens_id": p["lens_id"],
                    "name": p["name"],
                    "description": p["description"],
                    "criteria": dict(p["criteria"]),
                    "voice_auto_broadcast": False,
                    "pinned": bool(p.get("pinned", True)),
                    "is_builtin": True,
                    "created_at": "",
                    "updated_at": "",
                }
                for p in self._BUILTIN_LENSES
            ]
        return [self._decode_lens(dict(r)) for r in rows]

    def get_lens(self, lens_id: str) -> dict[str, Any] | None:
        if not self.read_only:
            self.ensure_default_lenses()
        with self.connection() as db:
            row = db.execute("SELECT * FROM saved_lenses WHERE lens_id=?", (lens_id,)).fetchone()
        if row:
            return self._decode_lens(dict(row))
        if self.read_only:
            for p in self._BUILTIN_LENSES:
                if p["lens_id"] == lens_id:
                    return {
                        "lens_id": p["lens_id"],
                        "name": p["name"],
                        "description": p["description"],
                        "criteria": dict(p["criteria"]),
                        "voice_auto_broadcast": False,
                        "pinned": bool(p.get("pinned", True)),
                        "is_builtin": True,
                        "created_at": "",
                        "updated_at": "",
                    }
        return None

    def upsert_lens(
        self,
        *,
        name: str,
        criteria: dict[str, Any],
        description: str = "",
        lens_id: str = "",
        voice_auto_broadcast: bool = False,
        pinned: bool = True,
    ) -> dict[str, Any]:
        self.ensure_default_lenses()
        lid = (lens_id or "").strip() or ("lens-" + uuid.uuid4().hex[:10])
        now = utc_now()
        with self.connection() as db:
            existing = db.execute("SELECT created_at, is_builtin FROM saved_lenses WHERE lens_id=?", (lid,)).fetchone()
            created_at = str(existing["created_at"]) if existing else now
            is_builtin = int(existing["is_builtin"]) if existing else 0
            db.execute(
                """INSERT INTO saved_lenses(
                       lens_id, name, description, criteria_json, voice_auto_broadcast, pinned, is_builtin, created_at, updated_at
                   ) VALUES(?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(lens_id) DO UPDATE SET
                     name=excluded.name,
                     description=excluded.description,
                     criteria_json=excluded.criteria_json,
                     voice_auto_broadcast=excluded.voice_auto_broadcast,
                     pinned=excluded.pinned,
                     updated_at=excluded.updated_at""",
                (
                    lid[:64],
                    name.strip()[:60],
                    description.strip()[:240],
                    json.dumps(criteria, ensure_ascii=False),
                    1 if voice_auto_broadcast else 0,
                    1 if pinned else 0,
                    is_builtin,
                    created_at,
                    now,
                ),
            )
            row = db.execute("SELECT * FROM saved_lenses WHERE lens_id=?", (lid[:64],)).fetchone()
        return self._decode_lens(dict(row))

    def set_lens_voice_auto(self, lens_id: str, enabled: bool) -> dict[str, Any] | None:
        self.ensure_default_lenses()
        now = utc_now()
        with self.connection() as db:
            cur = db.execute(
                "UPDATE saved_lenses SET voice_auto_broadcast=?, updated_at=? WHERE lens_id=?",
                (1 if enabled else 0, now, lens_id),
            )
            if cur.rowcount == 0:
                return None
            row = db.execute("SELECT * FROM saved_lenses WHERE lens_id=?", (lens_id,)).fetchone()
        return self._decode_lens(dict(row)) if row else None

    def delete_lens(self, lens_id: str) -> bool:
        self.ensure_default_lenses()
        with self.connection() as db:
            cur = db.execute("DELETE FROM saved_lenses WHERE lens_id=?", (lens_id,))
            return cur.rowcount > 0

    def list_voice_auto_lenses(self) -> list[dict[str, Any]]:
        self.ensure_default_lenses()
        with self.connection() as db:
            rows = db.execute("SELECT * FROM saved_lenses WHERE voice_auto_broadcast=1 ORDER BY updated_at DESC").fetchall()
        return [self._decode_lens(dict(r)) for r in rows]

    # ---------- Voice Broadcasts Archive ----------
    @staticmethod
    def _decode_voice_broadcast(row: dict[str, Any]) -> dict[str, Any]:
        from .i18n import normalize_language

        d = dict(row)
        raw_ids = d.pop("item_ids_json", "[]")
        try:
            d["item_ids"] = json.loads(raw_ids) if isinstance(raw_ids, str) else list(raw_ids)
        except Exception:
            d["item_ids"] = []
        d["audio_ready"] = bool(d.get("audio_ready"))
        d["language"] = normalize_language(d.get("language"))
        return d

    def save_voice_broadcast(
        self,
        *,
        kind: str,
        title: str,
        script_text: str,
        audio_filename: str = "",
        audio_ready: bool = False,
        voice_name: str = "zh-CN-YunxiNeural",
        voice_rate: str = "+6%",
        priority_tier: str = "P1",
        lens_id: str = "",
        item_ids: list[str] | None = None,
        duration_est_sec: int = 0,
        language: str = "zh-CN",
    ) -> dict[str, Any]:
        from .i18n import normalize_language

        eff_lang = normalize_language(language)
        bid = "vb-" + uuid.uuid4().hex[:12]
        now = utc_now()
        with self.connection() as db:
            db.execute(
                """INSERT INTO voice_broadcasts(
                       broadcast_id, kind, language, title, script_text, audio_filename, audio_ready,
                       voice_name, voice_rate, priority_tier, lens_id, item_ids_json, duration_est_sec, created_at
                   ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    bid,
                    kind[:24],
                    eff_lang,
                    title[:180],
                    script_text[:6000],
                    audio_filename[:160],
                    1 if audio_ready else 0,
                    voice_name[:60],
                    voice_rate[:16],
                    priority_tier[:8],
                    lens_id[:64],
                    json.dumps(item_ids or [], ensure_ascii=False),
                    max(0, int(duration_est_sec)),
                    now,
                ),
            )
            # Keep most recent 120 broadcast records bounded
            db.execute(
                """DELETE FROM voice_broadcasts
                   WHERE broadcast_id NOT IN (
                       SELECT broadcast_id FROM voice_broadcasts ORDER BY created_at DESC LIMIT 120
                   )"""
            )
            row = db.execute("SELECT * FROM voice_broadcasts WHERE broadcast_id=?", (bid,)).fetchone()
        return self._decode_voice_broadcast(dict(row))

    def list_voice_broadcasts(self, limit: int = 20, *, language: str | None = None) -> list[dict[str, Any]]:
        from .i18n import normalize_language

        lim = max(1, min(limit, 80))
        with self.connection() as db:
            if language:
                rows = db.execute(
                    "SELECT * FROM voice_broadcasts WHERE language=? ORDER BY created_at DESC LIMIT ?",
                    (normalize_language(language), lim),
                ).fetchall()
            else:
                rows = db.execute(
                    "SELECT * FROM voice_broadcasts ORDER BY created_at DESC LIMIT ?",
                    (lim,),
                ).fetchall()
        return [self._decode_voice_broadcast(dict(r)) for r in rows]

    def get_voice_broadcast(self, broadcast_id: str) -> dict[str, Any] | None:
        with self.connection() as db:
            row = db.execute("SELECT * FROM voice_broadcasts WHERE broadcast_id=?", (broadcast_id,)).fetchone()
        return self._decode_voice_broadcast(dict(row)) if row else None

    def latest_voice_broadcast(self, *, language: str | None = None) -> dict[str, Any] | None:
        rows = self.list_voice_broadcasts(limit=1, language=language)
        return rows[0] if rows else None

    # ---------- Mobile One-Time Pairing Codes & Hashed Server-Side Sessions ----------
    def create_mobile_pair_code(
        self,
        raw_code: str,
        *,
        device_label: str = "手机语音伴侣",
        ttl_seconds: int = 120,
    ) -> dict[str, Any]:
        code_hash = hashlib.sha256(raw_code.encode("utf-8")).hexdigest()
        now_dt = datetime.now(timezone.utc)
        now = now_dt.replace(microsecond=0).isoformat()
        exp = (now_dt + timedelta(seconds=max(30, min(ttl_seconds, 300)))).replace(microsecond=0).isoformat()
        with self.connection() as db:
            # Invalidate expired and any prior unused pairing codes so rotating QR cleanly voids old codes
            db.execute("DELETE FROM mobile_pair_codes WHERE used_at='' OR expires_at < ?", (now,))
            db.execute(
                "INSERT INTO mobile_pair_codes(code_hash, device_label, expires_at, used_at, created_at) VALUES(?,?,?,'',?)",
                (code_hash, device_label.strip()[:60] or "手机语音伴侣", exp, now),
            )
        return {"device_label": device_label.strip()[:60] or "手机语音伴侣", "expires_at": exp, "ttl_seconds": ttl_seconds}

    def consume_mobile_pair_code_and_create_session(
        self,
        raw_code: str,
        raw_session_secret: str,
        *,
        user_agent: str = "",
        tailscale_user: str = "",
        session_ttl_days: int = 7,
    ) -> dict[str, Any] | None:
        """Atomically verify & consume a one-time pairing code (single-use, TTL-checked) and issue a hashed session."""
        if not raw_code or len(raw_code) < 16 or not raw_session_secret:
            return None
        code_hash = hashlib.sha256(raw_code.encode("utf-8")).hexdigest()
        sess_hash = hashlib.sha256(raw_session_secret.encode("utf-8")).hexdigest()
        now_dt = datetime.now(timezone.utc)
        now = now_dt.replace(microsecond=0).isoformat()
        exp = (now_dt + timedelta(days=max(1, min(session_ttl_days, 30)))).replace(microsecond=0).isoformat()
        sid = "mob-" + uuid.uuid4().hex[:10]
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT device_label, expires_at, used_at FROM mobile_pair_codes WHERE code_hash=?",
                (code_hash,),
            ).fetchone()
            if not row:
                return None
            if str(row["used_at"]) != "" or str(row["expires_at"]) < now:
                return None
            cur = db.execute(
                "UPDATE mobile_pair_codes SET used_at=? WHERE code_hash=? AND used_at=''",
                (now, code_hash),
            )
            if cur.rowcount != 1:
                return None
            label = str(row["device_label"] or "手机语音伴侣")
            db.execute(
                """INSERT INTO mobile_sessions(
                       session_hash, session_id, device_label, user_agent, tailscale_user,
                       created_at, last_seen_at, expires_at, revoked_at
                   ) VALUES(?,?,?,?,?,?,?,?,'')""",
                (sess_hash, sid, label, user_agent[:200], tailscale_user[:120], now, now, exp),
            )
            return {
                "session_id": sid,
                "device_label": label,
                "tailscale_user": tailscale_user[:120],
                "created_at": now,
                "expires_at": exp,
            }

    def validate_mobile_session(self, raw_session_secret: str) -> dict[str, Any] | None:
        if not raw_session_secret or len(raw_session_secret) < 16:
            return None
        sess_hash = hashlib.sha256(raw_session_secret.encode("utf-8")).hexdigest()
        now_dt = datetime.now(timezone.utc)
        now = now_dt.replace(microsecond=0).isoformat()
        with self.connection() as db:
            row = db.execute(
                """SELECT session_id, device_label, user_agent, tailscale_user, created_at, last_seen_at, expires_at
                   FROM mobile_sessions
                   WHERE session_hash=? AND revoked_at='' AND expires_at >= ?""",
                (sess_hash, now),
            ).fetchone()
            if not row:
                return None
            # Throttle WAL writes: update last_seen_at at most once every 60 seconds
            if self._is_iso_stale(str(row["last_seen_at"] or ""), now_dt=now_dt, stale_seconds=60):
                db.execute("UPDATE mobile_sessions SET last_seen_at=? WHERE session_hash=?", (now, sess_hash))
            return dict(row)

    def list_mobile_sessions(self) -> list[dict[str, Any]]:
        now = utc_now()
        with self.connection() as db:
            rows = db.execute(
                """SELECT session_id, device_label, user_agent, tailscale_user, created_at, last_seen_at, expires_at
                   FROM mobile_sessions
                   WHERE revoked_at='' AND expires_at >= ?
                   ORDER BY last_seen_at DESC LIMIT 30""",
                (now,),
            ).fetchall()
        return [dict(r) for r in rows]

    def revoke_mobile_session(self, session_id: str) -> bool:
        now = utc_now()
        with self.connection() as db:
            cur = db.execute(
                "UPDATE mobile_sessions SET revoked_at=? WHERE session_id=? AND revoked_at=''",
                (now, session_id),
            )
            return cur.rowcount > 0

    def revoke_mobile_session_by_secret(self, raw_session_secret: str) -> bool:
        if not raw_session_secret:
            return False
        sess_hash = hashlib.sha256(raw_session_secret.encode("utf-8")).hexdigest()
        now = utc_now()
        with self.connection() as db:
            cur = db.execute(
                "UPDATE mobile_sessions SET revoked_at=? WHERE session_hash=? AND revoked_at=''",
                (now, sess_hash),
            )
            return cur.rowcount > 0

    def revoke_all_mobile_sessions(self) -> int:
        now = utc_now()
        with self.connection() as db:
            cur = db.execute("UPDATE mobile_sessions SET revoked_at=? WHERE revoked_at=''", (now,))
            db.execute("DELETE FROM mobile_pair_codes")
            return cur.rowcount
