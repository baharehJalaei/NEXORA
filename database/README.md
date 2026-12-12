# NEXORA Database — Local Development

These scripts create only the initial application role and an empty database.
Domain tables are intentionally deferred until the Playbooks and master
register workbook have been reviewed.

## Prerequisites

- PostgreSQL installed and running.
- psql available in PATH.
- Access using an administrator role (commonly postgres).

## Windows PowerShell — first-time setup

Run these commands from the repository root.

1. Open a PostgreSQL session:

   psql -U postgres -d postgres

2. At the postgres=# prompt, execute:

   \i database/bootstrap/01_create_role.sql
   \password nexora_app
   \q

   Enter a strong local password when prompted. Do not commit it.

3. Back in PowerShell, create the database:

   psql -U postgres -d postgres -f database/bootstrap/02_create_database.sql

4. Verify the database from PowerShell:

   psql -U postgres -d postgres -c "SELECT datname, pg_encoding_to_char(encoding) AS encoding FROM pg_database WHERE datname = 'nexora_db';"

5. Verify application-role connectivity:

   psql -h localhost -U nexora_app -d nexora_db

   Then run:

   SELECT current_database(), current_user, current_setting('server_encoding');
   \q

## Safety

- Never commit .env, passwords, credential-bearing connection strings,
  private keys, or production secrets.
- Use separate databases and credentials per environment.
- Do not use the PostgreSQL superuser from the application.
- Schema migrations and domain tables will be introduced after architecture
  and data-model validation against the source documents.

## Current baseline

| Item | Value |
|---|---|
| Database | nexora_db |
| Application role | nexora_app |
| Encoding | UTF8 |
| Initial schema | PostgreSQL default public |
| Domain tables | Not created yet |
