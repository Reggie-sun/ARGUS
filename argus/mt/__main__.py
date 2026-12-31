"""CLI entrypoint for `argus-app.service` (ARGUS Route B × AURELIS Multi-Tenant)."""

from __future__ import annotations

import argparse
import os

import uvicorn

from .app import create_mt_app


def main() -> None:
    parser = argparse.ArgumentParser(description="Run ARGUS Route B Multi-Tenant Service (AURELIS SSO)")
    parser.add_argument("--host", default=os.getenv("ARGUS_MT_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.getenv("ARGUS_MT_PORT", "18526")))
    parser.add_argument("--database-url", default=os.getenv("ARGUS_MT_DATABASE_URL", "sqlite:///data/argus_mt.sqlite3"))
    parser.add_argument(
        "--dev-local-auth",
        action="store_true",
        default=os.getenv("ARGUS_MT_DEV_LOCAL_AUTH", "").strip().lower() in {"1", "true", "yes"},
        help="Enable loopback-only local demo login accounts (NEVER enable in production)",
    )
    args = parser.parse_args()

    app = create_mt_app(database_url=args.database_url, dev_local_auth=args.dev_local_auth)
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
