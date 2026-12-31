"""Transactional migrations for the dedicated local development database."""
import hashlib
from pathlib import Path
from .config import Settings

ROOT = Path(__file__).parent / "migrations"
MIGRATIONS = (ROOT / "001_core.sql", ROOT / "002_identity.sql", ROOT / "003_access.sql", ROOT / "004_catalog.sql", ROOT / "005_governance.sql", ROOT / "006_recovery.sql", ROOT / "007_workflow.sql")
VERSION = len(MIGRATIONS)
TABLES = ("platform_metadata", "units", "people", "access_groups", "group_edges",
          "memberships", "roles", "group_roles", "identity_events",
          "organizations", "positions", "occupants", "position_groups", "policies",
          "credentials", "sessions", "auth_events", "access_requests", "record_owners", "role_limits",
          "catalog_templates", "catalog_objects", "catalog_sources", "catalog_external_ids",
          "catalog_values", "catalog_effective", "catalog_relations", "catalog_receipts", "catalog_history",
          "asset_governance", "asset_rule_settings", "processes", "process_activities", "process_catalog_links",
          "service_raci", "catalog_risks", "risk_catalog_links", "governance_history", "risk_policy_versions", "password_recovery", "workflow_versions", "workflow_runs", "workflow_tasks", "workflow_events")


def history():
    # read_text normalizes CRLF on Windows, as in the original migration.
    return [(v, hashlib.sha256(path.read_text(encoding="utf-8").encode()).hexdigest())
            for v, path in enumerate(MIGRATIONS, 1)]


def connect(settings: Settings):
    import psycopg
    return psycopg.connect(host=settings.db_host, port=settings.db_port,
                           dbname=settings.db_name, user=settings.db_user,
                           password=settings.db_password, connect_timeout=3,
                           options="-c statement_timeout=5000 -c lock_timeout=5000")


def schema_state(conn):
    if conn.execute("SELECT to_regclass('nexora_core.schema_migrations')").fetchone()[0] is None:
        return "migration_required", None
    rows = conn.execute("SELECT version, checksum FROM nexora_core.schema_migrations ORDER BY version").fetchall()
    version = rows[-1][0] if rows else None
    if rows != history()[:len(rows)]:
        return "schema_mismatch", version
    required = TABLES[:{None: 0, 1: 1, 2: 9, 3: 20, 4: 29, 5: 39, 6: 40}.get(version, len(TABLES))]
    if required and not conn.execute("""
        SELECT bool_and(to_regclass('nexora_core.' || tab) IS NOT NULL)
        FROM unnest(%s::text[]) AS tab""", (list(required),)).fetchone()[0]:
        return "schema_mismatch", version
    return ("ready" if version == VERSION else "migration_required"), version


def migrate(settings: Settings):
    if not settings.db_enabled:
        raise ValueError("Database not enabled")
    with connect(settings) as conn:
        conn.execute("SELECT pg_advisory_xact_lock(734191, 1)")
        conn.execute("CREATE SCHEMA IF NOT EXISTS nexora_core")
        conn.execute("""CREATE TABLE IF NOT EXISTS nexora_core.schema_migrations
            (version integer PRIMARY KEY, checksum text NOT NULL,
             applied_at timestamptz NOT NULL DEFAULT now())""")
        status, version = schema_state(conn)
        if status == "schema_mismatch":
            raise RuntimeError("Unexpected migration history or missing tables")
        if status == "ready":
            return "already_applied"
        for number, checksum in history()[version or 0:]:
            conn.execute(MIGRATIONS[number - 1].read_text(encoding="utf-8"))
            if number==5:
                from .catalog_schema import publish_v6_templates
                publish_v6_templates(conn)
            conn.execute("INSERT INTO nexora_core.schema_migrations (version, checksum) VALUES (%s, %s)",
                         (number, checksum))
        if schema_state(conn) != ("ready", VERSION):
            raise RuntimeError("Schema verification failed")
    return "applied"


def health(settings: Settings):
    if not settings.db_enabled:
        return {"status": "not_configured", "schema_version": None}
    try:
        with connect(settings) as conn:
            status, version = schema_state(conn)
            return {"status": status, "schema_version": version}
    except Exception:
        return {"status": "unavailable", "schema_version": None}
