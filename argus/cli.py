"""Command line entry point for ARGUS."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

from .config import Settings
from .models import ProfileTopic, UserProfile
from .pipeline import Pipeline
from .security import harden_process, redact_secrets


_SOURCE_FIELDS = (
    "source_name",
    "source_kind",
    "status",
    "consecutive_failures",
    "success_rate",
    "total_runs",
    "last_fetched",
    "last_success_at",
    "last_run_at",
    "last_error",
)


def _positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be >= 1")
    return number


def _terminal_safe(value: object) -> str:
    """One-line, secret-redacted text without control characters (errors come from remote servers)."""
    flat = " ".join(str(value or "").split())
    # Strip before redacting, otherwise a control byte can split a token pattern.
    return redact_secrets("".join(ch for ch in flat if ch.isprintable()))


def _encodable(text: str) -> str:
    """Escape what the current stdout encoding cannot print, so --check still returns its exit code."""
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    return text.encode(encoding, "backslashreplace").decode(encoding)


def _source_rows(health: list[dict], active: set[str], *, failing_only: bool = False) -> list[dict]:
    rows = []
    for entry in health:
        if failing_only and not int(entry.get("consecutive_failures") or 0):
            continue
        row = {key: entry.get(key) for key in _SOURCE_FIELDS}
        row["active"] = entry.get("source_name") in active
        for key in ("source_name", "last_error"):
            row[key] = _terminal_safe(row[key])
        rows.append(row)
    return rows


def _format_source_table(rows: list[dict]) -> str:
    lines = ["STATUS    FAILS  SUCCESS  LAST_SUCCESS      SOURCE"]
    for row in rows:
        last_ok = str(row["last_success_at"] or "")[:16] or "never"
        lines.append(
            f"{str(row['status']):<9} {int(row['consecutive_failures'] or 0):>5}  "
            f"{float(row['success_rate'] or 0.0):>6.1f}%  {last_ok:<16}  {row['source_name']}"
            f"{'' if row['active'] else ' (inactive)'}"
        )
        if int(row["consecutive_failures"] or 0) and row["last_error"]:
            lines.append(f"          ! {row['last_error'][:160]}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="argus", description="ARGUS Personal Global Intelligence System")
    parser.add_argument("--config", default="argus.config.json", help="JSON configuration path")
    sub = parser.add_subparsers(dest="command", required=True)

    collect = sub.add_parser("collect", help="Run Radar + Webpage Diff + Aurelis Intelligence + Outbox Delivery")
    collect.add_argument("--console", action="store_true")
    collect.add_argument("--p1-digest", action="store_true")
    collect.add_argument("--no-watches", action="store_true")
    collect.add_argument("--public-snapshot", default="", help="Optional path to atomically export DELETE-mode public SQLite snapshot")

    hunt = sub.add_parser("hunt", help="Run bounded Hunter active discovery cycle")
    hunt.add_argument("--query", default="", help="Optional custom discovery topic")

    deliver = sub.add_parser("deliver", help="Flush due items from SQLite delivery outbox")
    deliver.add_argument("--limit", type=int, default=25)

    run = sub.add_parser("run", help="Run continuous collection & delivery loop")
    run.add_argument("--interval", type=int, default=1800, help="Seconds between cycles (min 60)")
    run.add_argument("--once", action="store_true")
    run.add_argument("--console", action="store_true")
    run.add_argument("--public-snapshot", default="", help="Optional path to atomically refresh public SQLite snapshot after every cycle")

    serve = sub.add_parser("serve", help="Start private operator Web/PWA dashboard + optional background scheduler")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=18520)
    serve.add_argument("--interval", type=int, default=1800, help="Background collect interval in seconds (0 disables)")
    serve.add_argument(
        "--mobile-lan-port",
        type=int,
        default=0,
        help="Optional dedicated mobile-only LAN companion port bound strictly to private RFC1918 NICs (0 disables)",
    )

    serve_pub = sub.add_parser("serve-public", help="Start standalone read-only public showcase web process (VPS)")
    serve_pub.add_argument("--host", default="127.0.0.1")
    serve_pub.add_argument("--port", type=int, default=18525)
    serve_pub.add_argument("--db", default="", help="Optional path to dedicated read-only public SQLite snapshot")
    serve_pub.add_argument(
        "--trust-proxy",
        action="store_true",
        help="Alias for --proxy-mode nginx (trust local loopback Nginx/Caddy X-Real-IP/rightmost X-Forwarded-For)",
    )
    serve_pub.add_argument(
        "--proxy-mode",
        choices=["none", "nginx", "cloudflare"],
        default="",
        help="Client IP extraction mode behind local loopback proxy (use 'cloudflare' behind Cloudflare Tunnel)",
    )
    serve_pub.add_argument("--site-title", default="ARGUS 全球 AI 情报态势台")
    serve_pub.add_argument(
        "--public-base-url",
        default="",
        help="Canonical public origin URL (e.g. https://intel.example.com) for SEO canonical, sitemap, RSS, and OG tags (or set ARGUS_PUBLIC_BASE_URL)",
    )

    exp_pub = sub.add_parser("export-public-db", help="Atomically export DELETE-mode public SQLite snapshot")
    exp_pub.add_argument("dest", help="Target path for atomic public snapshot SQLite file")

    brief = sub.add_parser("brief", help="Print recent stored intelligence cards")
    brief.add_argument("--limit", type=int, default=15)
    brief.add_argument("--minimum-score", type=float, default=0.0)
    brief.add_argument("--tier", choices=["P0", "P1", "P2"], default=None)

    report = sub.add_parser("report", help="Generate Daily/Weekly/Monthly Markdown brief")
    report.add_argument("--days", type=int, default=7)
    report.add_argument("--deliver", action="store_true")

    ask = sub.add_parser("ask", help="Grounded Q&A against historical SQLite Memory")
    ask.add_argument("question")

    research = sub.add_parser("research", help="Run Stage-2 bounded Deep Research")
    research.add_argument("--topic", default="")
    research.add_argument("--item-id", default="")

    fb = sub.add_parser("feedback", help="Record user feedback on an item")
    fb.add_argument("item_id")
    fb.add_argument("label", choices=["saved", "ignored", "not_interested", "deep_research", "relevant", "irrelevant", "dismissed"])
    fb.add_argument("--note", default="")

    prof = sub.add_parser("profile", help="Inspect or modify user intelligence profile")
    prof.add_argument("--add-id", default="")
    prof.add_argument("--add-name", default="")
    prof.add_argument("--add-keywords", default="")
    prof.add_argument("--remove-id", default="")

    backup = sub.add_parser("backup", help="Create online SQLite backup")
    backup.add_argument("dest")

    bf = sub.add_parser("backfill", help="Drain fallback LLM analysis backlog")
    bf.add_argument("--batch-size", type=int, default=20)
    bf.add_argument("--daily-cap", type=int, default=0, help="Deprecated no-op (daily LLM call cap removed)")

    rc = sub.add_parser("recluster", help="Run idempotent cross-lingual event reclustering")
    rc.add_argument("--limit", type=int, default=240)

    tp = sub.add_parser("trial-promote", help="Trial-fetch top Hunter candidates and promote verified sources")
    tp.add_argument("--max-promote", type=int, default=3)
    tp.add_argument("--min-quality", type=float, default=8.5)

    sub.add_parser("retention", help="Prune orphaned cached voice MP3 files")

    sub.add_parser("status", help="Show SQLite store & outbox statistics")

    srcs = sub.add_parser("sources", help="Show per-source collection health, worst first")
    srcs.add_argument("--failing", action="store_true", help="Only sources whose latest run failed or degraded")
    srcs.add_argument("--json", action="store_true", help="Machine-readable output")
    srcs.add_argument(
        "--check",
        type=_positive_int,
        default=0,
        metavar="N",
        help="Exit with code 3 if any active source has failed N or more times in a row",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    harden_process()
    args = build_parser().parse_args(argv)
    try:
        if args.command == "serve":
            import asyncio
            import uvicorn
            from .voice import detect_physical_lan_interfaces
            from .web import create_app, create_lan_mobile_app

            host_norm = (args.host or "127.0.0.1").strip().lower()
            is_loopback = host_norm in {"127.0.0.1", "localhost", "::1"}
            if not is_loopback:
                api_tok = os.getenv("ARGUS_API_TOKEN", "").strip()
                tok_low = api_tok.lower()
                weak_placeholders = (
                    "change-me",
                    "changeme",
                    "replace-me",
                    "your-token",
                    "your_token",
                    "example-token",
                    "default-token",
                    "password",
                )
                if not api_tok:
                    raise SystemExit(
                        f"Refusing to bind ARGUS to non-loopback host {args.host!r} without ARGUS_API_TOKEN set."
                    )
                if len(api_tok) < 16 or any(p in tok_low for p in weak_placeholders):
                    raise SystemExit(
                        "Refusing to bind ARGUS to non-loopback host with weak or placeholder ARGUS_API_TOKEN "
                        "(require >=16 random characters, e.g. `openssl rand -hex 24`)."
                    )
            lan_port = int(args.mobile_lan_port or 0)
            if lan_port and (lan_port < 1024 or lan_port > 65535 or lan_port == args.port):
                raise ValueError("--mobile-lan-port must be 0 or in 1024..65535 and distinct from --port")
            lan_hosts = [e["ip"] for e in detect_physical_lan_interfaces()] if lan_port > 0 else []
            app = create_app(
                args.config,
                background_interval_seconds=args.interval,
                mobile_lan_port=lan_port if lan_hosts else 0,
                mobile_lan_hosts=lan_hosts,
            )
            if not lan_port or not lan_hosts:
                uvicorn.run(app, host=args.host, port=args.port, log_level="info", proxy_headers=False)
                return 0

            mobile_lan_asgi = create_lan_mobile_app(app)

            async def _serve_dual() -> None:
                main_cfg = uvicorn.Config(
                    app,
                    host=args.host,
                    port=args.port,
                    log_level="info",
                    proxy_headers=False,
                )
                main_srv = uvicorn.Server(main_cfg)
                lan_servers: list[uvicorn.Server] = []
                for ip_addr in lan_hosts:
                    lcfg = uvicorn.Config(
                        mobile_lan_asgi,
                        host=ip_addr,
                        port=lan_port,
                        log_level="info",
                        proxy_headers=False,
                        lifespan="off",
                    )
                    lsrv = uvicorn.Server(lcfg)
                    lsrv.install_signal_handlers = lambda: None  # type: ignore[method-assign]
                    lan_servers.append(lsrv)

                async def _run_lan(srv: uvicorn.Server, ip_addr: str) -> None:
                    try:
                        await srv.serve()
                    except BaseException as exc:
                        if ip_addr in lan_hosts:
                            lan_hosts.remove(ip_addr)
                        print(
                            f"ARGUS mobile LAN listener on {ip_addr}:{lan_port} stopped: {type(exc).__name__}: {exc}",
                            file=sys.stderr,
                        )

                lan_tasks = [asyncio.create_task(_run_lan(s, ip)) for s, ip in zip(lan_servers, lan_hosts)]
                try:
                    await main_srv.serve()
                finally:
                    for s in lan_servers:
                        s.should_exit = True
                    if lan_tasks:
                        await asyncio.gather(*lan_tasks, return_exceptions=True)

            asyncio.run(_serve_dual())
            return 0

        if args.command == "serve-public":
            import uvicorn
            from .public_web import create_public_app

            pub_app = create_public_app(
                args.config,
                db_path_override=(args.db.strip() or None),
                trust_proxy_headers=bool(args.trust_proxy),
                proxy_mode=(args.proxy_mode.strip() or None),
                site_title=str(args.site_title or "ARGUS 全球 AI 情报态势台"),
                public_base_url=(args.public_base_url.strip() or None),
            )
            uvicorn.run(pub_app, host=args.host, port=args.port, log_level="info", proxy_headers=False)
            return 0

        settings = Settings.load(args.config)
        pipeline = Pipeline(settings)

        if args.command == "export-public-db":
            dest = pipeline.store.export_public_snapshot(args.dest)
            print(json.dumps({"public_snapshot": str(dest)}, ensure_ascii=False))
            return 0

        if args.command == "collect":
            rep = pipeline.collect(
                console=args.console,
                include_watches=not args.no_watches,
                flush_outbox=True,
                emit_p1_digest=args.p1_digest,
            )
            if args.public_snapshot:
                pipeline.store.export_public_snapshot(args.public_snapshot)
            print(
                json.dumps(
                    {
                        "run_id": rep.run_id,
                        "fetched": rep.fetched,
                        "webpage_events": rep.webpage_events,
                        "new_items": rep.new_items,
                        "analyzed_llm": rep.analyzed_llm,
                        "analyzed_fallback": rep.analyzed_fallback,
                        "enqueued": rep.enqueued,
                        "delivered": rep.delivered,
                        "errors": rep.errors,
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
            return 0

        if args.command == "hunt":
            hrep = pipeline.hunt(custom_query=args.query)
            print(
                json.dumps(
                    {
                        "hunt_id": hrep.hunt_id,
                        "queries_used": hrep.queries_used,
                        "budget_max": hrep.budget_max,
                        "stop_reason": hrep.stop_reason,
                        "candidates_added": hrep.candidates_added,
                        "errors": hrep.errors,
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
            return 0

        if args.command == "deliver":
            d = pipeline.dispatcher.flush(limit=args.limit)
            print(
                json.dumps(
                    {
                        "sent": d.sent,
                        "deferred_dnd": d.deferred_dnd,
                        "deferred_rate_limit": d.deferred_rate_limit,
                        "retried": d.retried,
                        "dead_lettered": d.dead_lettered,
                        "errors": d.errors,
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
            return 0

        if args.command == "run":
            import asyncio

            if args.interval < 60:
                raise ValueError("run interval must be at least 60 seconds")
            pub_snap = (args.public_snapshot or "").strip()
            if args.once:
                rep = pipeline.collect(console=args.console, flush_outbox=True, emit_p1_digest=True)
                pipeline.store.record_scheduler_job(
                    "collect",
                    status="ok" if not rep.errors else "degraded",
                    summary=f"抓取 {rep.fetched} · 新增 {rep.new_items} · LLM {rep.analyzed_llm} · 投递 {rep.delivered}",
                    error="; ".join(rep.errors[:3]),
                )
                if pub_snap:
                    pipeline.store.export_public_snapshot(pub_snap)
                print(
                    json.dumps(
                        {
                            "run_id": rep.run_id,
                            "fetched": rep.fetched,
                            "new_items": rep.new_items,
                            "analyzed_llm": rep.analyzed_llm,
                            "delivered": rep.delivered,
                            "errors": rep.errors,
                        },
                        ensure_ascii=False,
                    ),
                    flush=True,
                )
                return 0

            async def _scheduler_main() -> None:
                if pub_snap:
                    try:
                        pipeline.store.export_public_snapshot(pub_snap)
                    except Exception as exc:
                        print(f"ARGUS initial public snapshot error: {type(exc).__name__}", file=sys.stderr, flush=True)

                async def _collect_loop() -> None:
                    while True:
                        try:
                            rep = await pipeline.collect_async(
                                console=args.console,
                                flush_outbox=True,
                                emit_p1_digest=True,
                            )
                            pipeline.store.record_scheduler_job(
                                "collect",
                                status="ok" if not rep.errors else "degraded",
                                summary=f"抓取 {rep.fetched} · 新增 {rep.new_items} · LLM {rep.analyzed_llm} · 投递 {rep.delivered}",
                                error="; ".join(rep.errors[:3]),
                            )
                            if pub_snap:
                                pipeline.store.export_public_snapshot(pub_snap)
                            print(
                                json.dumps(
                                    {
                                        "run_id": rep.run_id,
                                        "fetched": rep.fetched,
                                        "new_items": rep.new_items,
                                        "analyzed_llm": rep.analyzed_llm,
                                        "delivered": rep.delivered,
                                        "errors": rep.errors,
                                    },
                                    ensure_ascii=False,
                                ),
                                flush=True,
                            )
                        except Exception as exc:
                            pipeline.store.record_scheduler_job(
                                "collect",
                                status="error",
                                error=redact_secrets(f"{type(exc).__name__}: {exc}"),
                            )
                            print(f"ARGUS scheduler collect error: {type(exc).__name__}", file=sys.stderr, flush=True)
                        await asyncio.sleep(args.interval)

                async def _maint_loop() -> None:
                    while True:
                        try:
                            executed = await pipeline.run_scheduled_maintenance_tick_async()
                            if pub_snap and executed:
                                pipeline.store.export_public_snapshot(pub_snap)
                        except Exception as exc:
                            print(f"ARGUS scheduler maintenance error: {type(exc).__name__}", file=sys.stderr, flush=True)
                        await asyncio.sleep(60)

                await asyncio.gather(_collect_loop(), _maint_loop())

            asyncio.run(_scheduler_main())
            return 0

        if args.command == "brief":
            for it in pipeline.brief(limit=args.limit, minimum_score=args.minimum_score, tier=args.tier):
                print(json.dumps(it.to_public_dict(), ensure_ascii=False))
            return 0

        if args.command == "report":
            print(pipeline.generate_brief_report(days=args.days, enqueue_delivery=args.deliver))
            return 0

        if args.command == "ask":
            print(json.dumps(pipeline.ask(args.question), ensure_ascii=False, indent=2))
            return 0

        if args.command == "research":
            res = pipeline.deep_research(topic=args.topic, item_id=args.item_id)
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0

        if args.command == "feedback":
            res = pipeline.record_feedback_and_adapt(args.item_id, args.label, note=args.note)
            print(json.dumps(res, ensure_ascii=False))
            return 0

        if args.command == "profile":
            p = pipeline.reload_profile()
            if args.add_id and args.add_name:
                kws = [k.strip() for k in args.add_keywords.split(",") if k.strip()]
                topics = [t for t in p.topics if t.id != args.add_id]
                topics.append(ProfileTopic(id=args.add_id, name=args.add_name, keywords=kws, weight=1.4))
                p = pipeline.save_profile(p.model_copy(update={"topics": topics}))
            elif args.remove_id:
                topics = [t for t in p.topics if t.id != args.remove_id]
                p = pipeline.save_profile(p.model_copy(update={"topics": topics}))
            print(p.model_dump_json(indent=2))
            return 0

        if args.command == "backup":
            out = pipeline.store.backup_to(args.dest)
            print(json.dumps({"backup_path": str(out)}, ensure_ascii=False))
            return 0

        if args.command == "backfill":
            import asyncio
            res = asyncio.run(pipeline.run_llm_backfill_async(batch_size=args.batch_size, daily_call_cap=args.daily_cap))
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0

        if args.command == "recluster":
            res = pipeline.recluster_corpus(limit=args.limit)
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0

        if args.command == "trial-promote":
            import asyncio
            res = asyncio.run(
                pipeline.trial_and_promote_candidates_async(max_promote=args.max_promote, min_quality=args.min_quality)
            )
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0

        if args.command == "retention":
            res = pipeline.run_retention_cleanup()
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0

        if args.command == "status":
            print(json.dumps(pipeline.store.stats(), ensure_ascii=False, indent=2))
            return 0

        if args.command == "sources":
            health = pipeline.store.list_source_health()
            # Health records outlive their source; removed, disabled or paused ones must not trip --check.
            active = {s.name for s in pipeline.active_sources() if s.enabled}
            active |= {f"WebWatch: {w.name}" for w in pipeline.active_webpage_watches() if w.enabled}
            active = {name[:200] for name in active}  # health rows are stored truncated
            rows = _source_rows(health, active, failing_only=args.failing)
            if args.json:
                text = json.dumps(rows, ensure_ascii=False, indent=2)
                # \uXXXX escapes keep the output valid JSON on limited encodings.
                print(text if _encodable(text) == text else json.dumps(rows, indent=2))
            elif rows:
                print(_encodable(_format_source_table(rows)))
            elif health:
                print("No failing sources.")
            else:
                print("No source runs recorded yet. Run `argus collect` first.")
            tripped = args.check and any(
                e.get("source_name") in active and int(e.get("consecutive_failures") or 0) >= args.check
                for e in health
            )
            return 3 if tripped else 0

    except (OSError, ValueError, KeyError) as exc:
        print(f"ARGUS error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
