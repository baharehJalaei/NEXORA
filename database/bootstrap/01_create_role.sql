-- NEXORA local development bootstrap
-- Run as a PostgreSQL administrator, connected to database "postgres".

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'nexora_app'
    ) THEN
        CREATE ROLE nexora_app LOGIN;
    END IF;
END
$$;

-- Set the password interactively after running this file:
--   psql -U postgres -d postgres
--   \password nexora_app
