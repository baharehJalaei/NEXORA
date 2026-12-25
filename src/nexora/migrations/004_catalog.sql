-- Additive shared asset/service catalogue; leave all 001–003 tables and checksums intact.
CREATE TABLE nexora_core.catalog_templates(
 org integer NOT NULL REFERENCES nexora_core.organizations, kind text NOT NULL CHECK(kind IN ('asset','service')),
 version integer NOT NULL CHECK(version>=2), fields jsonb NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(), actor text NOT NULL, reason text NOT NULL,
 PRIMARY KEY(org,kind,version)
);
CREATE TABLE nexora_core.catalog_objects(
 org integer NOT NULL REFERENCES nexora_core.organizations, id text NOT NULL,
 kind text NOT NULL CHECK(kind IN ('asset','service')), template_version integer NOT NULL DEFAULT 1,
 revision integer NOT NULL DEFAULT 1 CHECK(revision>0), created_at timestamptz NOT NULL DEFAULT now(),
 updated_at timestamptz NOT NULL DEFAULT now(), actor text NOT NULL,
 PRIMARY KEY(org,id), CHECK((kind='asset' AND id LIKE 'AST-%') OR (kind='service' AND id LIKE 'SVC-%'))
);
CREATE INDEX catalog_objects_kind ON nexora_core.catalog_objects(org,kind,id);
CREATE TABLE nexora_core.catalog_sources(
 org integer NOT NULL REFERENCES nexora_core.organizations, code text NOT NULL, name text NOT NULL,
 kind text NOT NULL CHECK(kind IN ('asset','service')), active boolean NOT NULL DEFAULT true,
 priority integer NOT NULL CHECK(priority BETWEEN 1 AND 1000), freshness_seconds integer NOT NULL CHECK(freshness_seconds BETWEEN 60 AND 31536000),
 mapping jsonb NOT NULL, token_hash text NOT NULL UNIQUE,
 version integer NOT NULL DEFAULT 1, last_received timestamptz, created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(org,code)
);
-- One source/external identity maps to exactly one internal object. No IP/name-based merges.
CREATE TABLE nexora_core.catalog_external_ids(
 org integer NOT NULL, source_code text NOT NULL, external_id text NOT NULL, object_id text NOT NULL,
 FOREIGN KEY(org,source_code) REFERENCES nexora_core.catalog_sources(org,code),
 FOREIGN KEY(org,object_id) REFERENCES nexora_core.catalog_objects(org,id),
 PRIMARY KEY(org,source_code,external_id), UNIQUE(org,source_code,object_id)
);
-- Store a separate last observation per source (including manual fallback).
CREATE TABLE nexora_core.catalog_values(
 org integer NOT NULL, object_id text NOT NULL, field text NOT NULL,
 source_code text NOT NULL, origin text NOT NULL CHECK(origin IN ('manual','api')),
 value jsonb NOT NULL, observed_at timestamptz NOT NULL, received_at timestamptz NOT NULL DEFAULT now(),
 actor text NOT NULL, priority integer NOT NULL,
 FOREIGN KEY(org,object_id) REFERENCES nexora_core.catalog_objects(org,id),
 PRIMARY KEY(org,object_id,field,source_code)
);
CREATE TABLE nexora_core.catalog_effective(
 org integer NOT NULL, object_id text NOT NULL, field text NOT NULL, source_code text NOT NULL,
 conflict boolean NOT NULL DEFAULT false,
 FOREIGN KEY(org,object_id,field,source_code) REFERENCES nexora_core.catalog_values(org,object_id,field,source_code),
 PRIMARY KEY(org,object_id,field)
);
CREATE TABLE nexora_core.catalog_relations(
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 org integer NOT NULL, from_id text NOT NULL, to_id text NOT NULL,
 kind text NOT NULL CHECK(kind IN ('runs_on','depends_on','communicates_with','data_flow')),
 protocol text NOT NULL DEFAULT '', port integer CHECK(port BETWEEN 1 AND 65535), note text NOT NULL DEFAULT '',
 created_at timestamptz NOT NULL DEFAULT now(), actor text NOT NULL,
 CHECK(from_id<>to_id), UNIQUE(org,from_id,to_id,kind),
 FOREIGN KEY(org,from_id) REFERENCES nexora_core.catalog_objects(org,id),
 FOREIGN KEY(org,to_id) REFERENCES nexora_core.catalog_objects(org,id)
);
CREATE INDEX catalog_relations_to ON nexora_core.catalog_relations(org,to_id);
CREATE TABLE nexora_core.catalog_receipts(
 org integer NOT NULL, source_code text NOT NULL, event_id text NOT NULL, payload_hash text NOT NULL,
 object_id text NOT NULL, result jsonb NOT NULL, received_at timestamptz NOT NULL DEFAULT now(),
 FOREIGN KEY(org,source_code) REFERENCES nexora_core.catalog_sources(org,code),
 FOREIGN KEY(org,object_id) REFERENCES nexora_core.catalog_objects(org,id),
 PRIMARY KEY(org,source_code,event_id)
);
CREATE TABLE nexora_core.catalog_history(
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, org integer NOT NULL, object_id text NOT NULL,
 at timestamptz NOT NULL DEFAULT now(), actor text NOT NULL, operation text NOT NULL,
 field text, previous jsonb, current_value jsonb, reason text NOT NULL,
 FOREIGN KEY(org,object_id) REFERENCES nexora_core.catalog_objects(org,id)
);
CREATE INDEX catalog_history_object ON nexora_core.catalog_history(org,object_id,id DESC);
