"""Explicit, transactional bootstrap; never migrates on server startup."""
from pathlib import Path
import hashlib
from .config import Settings

SQL = Path(__file__).parent / "migrations" / "001_core.sql"
VERSION = 1

def checksum():
    return hashlib.sha256(SQL.read_text(encoding="utf-8").encode("utf-8")).hexdigest()

def connect(settings: Settings):
    import psycopg
    return psycopg.connect(host=settings.db_host, port=settings.db_port,
                           dbname=settings.db_name, user=settings.db_user,
                           password=settings.db_password, connect_timeout=3,
                           options="-c statement_timeout=5000 -c lock_timeout=5000")

def migrate(settings: Settings):
    if not settings.db_enabled:
        raise ValueError("Database not enabled")
    with connect(settings) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(734191, 1)")
            cur.execute("CREATE SCHEMA IF NOT EXISTS nexora_core")
            cur.execute("""CREATE TABLE IF NOT EXISTS nexora_core.schema_migrations
                (version integer PRIMARY KEY, checksum text NOT NULL,
                applied_at timestamptz NOT NULL DEFAULT now())""")
            cur.execute("SELECT checksum FROM nexora_core.schema_migrations WHERE version=%s", (VERSION,))
            existing = cur.fetchone()
            if existing:
                if existing[0] != checksum():
                    raise RuntimeError("Migration checksum mismatch")
                return "already_applied"
            cur.execute(SQL.read_text(encoding="utf-8"))
            cur.execute("INSERT INTO nexora_core.schema_migrations (version, checksum) VALUES (%s, %s)", (VERSION, checksum()))
    return "applied"

def health(settings: Settings):
    if not settings.db_enabled:
        return {"status": "not_configured", "schema_version": None}
    try:
        with connect(settings) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
                cur.execute("SELECT to_regclass('nexora_core.schema_migrations')")
                if not cur.fetchone()[0]:
                    return {"status": "migration_required", "schema_version": None}
                cur.execute("SELECT version, checksum FROM nexora_core.schema_migrations ORDER BY version DESC LIMIT 1")
                row = cur.fetchone()
                if not row:
                    return {"status": "migration_required", "schema_version": None}
                if row != (VERSION, checksum()):
                    return {"status": "schema_mismatch", "schema_version": row[0]}
                cur.execute("SELECT to_regclass('nexora_core.platform_metadata')")
                if not cur.fetchone()[0]:
                    return {"status": "schema_mismatch", "schema_version": row[0]}
                return {"status": "ready", "schema_version": row[0]}
    except Exception:
        # Never disclose passwords, DSNs or database exception strings via HTTP.
        return {"status": "unavailable", "schema_version": None}
