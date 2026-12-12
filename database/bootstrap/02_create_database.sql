-- Run as a PostgreSQL administrator, connected to database "postgres".
-- CREATE DATABASE must run outside a transaction.
-- Run only once; it intentionally fails if nexora_db already exists.

CREATE DATABASE nexora_db
    WITH
    OWNER = nexora_app
    ENCODING = 'UTF8'
    TEMPLATE = template0;
