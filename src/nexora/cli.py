"""Run locally without OS administrator privileges. Never put passwords in arguments."""
import argparse
from dataclasses import replace
import getpass
import json
import os
import secrets
import sys
import uvicorn
from .config import PROFILES, ROOT, Settings
from .db import migrate
from .modules import unavailable_selected

LOCAL_DATABASES = ("nexora_dev", "nexora_db")

def main():
    parser = argparse.ArgumentParser(description="NEXORA local development")
    parser.add_argument("--database", action="store_true", help="Connect to the dedicated development PostgreSQL database")
    parser.add_argument("--db-name", choices=LOCAL_DATABASES,
                        help="Explicit local development database (overrides NEXORA_DB_NAME)")
    parser.add_argument("--migrate", action="store_true", help="Explicitly apply the development bootstrap migration")
    parser.add_argument("--identity-admin", action="store_true", help="Enable the local development directory with a temporary access key")
    bundle_path = ROOT / "bundle-manifest.json"
    default_profile = json.loads(bundle_path.read_text(encoding="utf-8"))["profile"] if bundle_path.is_file() else "core"
    parser.add_argument("--profile", choices=PROFILES, default=default_profile)
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    if (args.migrate or args.identity_admin or args.db_name) and not args.database:
        parser.error("--migrate, --identity-admin and --db-name require --database")
    if not 1024 <= args.port <= 65535:
        parser.error("Choose an unprivileged port (1024-65535)")
    missing = unavailable_selected(args.profile)
    if missing:
        parser.error("Selected module not installed or incompatible: " + ", ".join(missing))
    os.environ["NEXORA_PROFILE"] = args.profile
    os.environ["NEXORA_DB_ENABLED"] = "1" if args.database else "0"
    settings = Settings.from_env()
    if args.db_name:
        settings = replace(settings, db_name=args.db_name)
    if args.migrate or args.identity_admin:
        # Local dev guard: do not run the bootstrap against an existing production DB.
        if (settings.db_host not in ("127.0.0.1", "localhost", "::1") or
            settings.db_name not in LOCAL_DATABASES or settings.db_user != "nexora_app"):
            parser.error("Identity admin and bootstrap are restricted to local nexora_dev or nexora_db with user nexora_app")
    if args.database:
        if args.migrate or args.identity_admin:
            print(f"PostgreSQL target: {settings.db_host}:{settings.db_port} / {settings.db_name} / {settings.db_user}")
        if not settings.db_password:
            settings = replace(settings, db_password=getpass.getpass("PostgreSQL password (not displayed): "))
    if args.migrate:
        try:
            print("Migration:", migrate(settings))
        except Exception as exc:
            print(f"Migration failed ({type(exc).__name__}). Check the target above, connection and permissions.", file=sys.stderr)
            if settings.db_name == "nexora_dev":
                print("If your local development database is nexora_db, add --db-name nexora_db.", file=sys.stderr)
            return 1
    try:
        from .app import create_app
        key = secrets.token_urlsafe(24) if args.identity_admin else None
        if key:
            print("Local admin key (private, valid until restart):", key, flush=True)
        uvicorn.run(create_app(settings, identity_key=key), host="127.0.0.1", port=args.port)
    finally:
        os.environ.pop("NEXORA_DB_PASSWORD", None)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
