CREATE TABLE IF NOT EXISTS nexora_core.platform_metadata (
    key text PRIMARY KEY,
    value text NOT NULL
);
INSERT INTO nexora_core.platform_metadata(key, value)
VALUES ('product','NEXORA'), ('environment','development')
ON CONFLICT (key) DO NOTHING;
