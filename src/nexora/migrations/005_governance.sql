-- Shared governance extension, preserving catalogue templates and all observed values.
CREATE TABLE nexora_core.asset_governance(
 org integer NOT NULL, object_id text NOT NULL, profile jsonb NOT NULL,
 updated_at timestamptz NOT NULL DEFAULT now(), actor text NOT NULL,
 PRIMARY KEY(org,object_id), FOREIGN KEY(org,object_id) REFERENCES nexora_core.catalog_objects(org,id)
);
CREATE TABLE nexora_core.asset_rule_settings(
 org integer NOT NULL REFERENCES nexora_core.organizations, code text NOT NULL,
 enabled boolean NOT NULL, severity text NOT NULL CHECK(severity IN ('high','medium','low')),
 reason text NOT NULL, actor text NOT NULL, updated_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(org,code)
);
CREATE TABLE nexora_core.processes(
 org integer NOT NULL REFERENCES nexora_core.organizations, id text NOT NULL, name text NOT NULL,
 description text NOT NULL DEFAULT '', kind text NOT NULL CHECK(kind IN ('business','technical','security','management')),
 owner_position integer NOT NULL, active boolean NOT NULL DEFAULT true, revision integer NOT NULL DEFAULT 1,
 created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(), actor text NOT NULL,
 PRIMARY KEY(org,id), UNIQUE(org,name)
);
CREATE TABLE nexora_core.process_activities(
 org integer NOT NULL, process_id text NOT NULL, id text NOT NULL, name text NOT NULL,
 active boolean NOT NULL DEFAULT true, created_at timestamptz NOT NULL DEFAULT now(), actor text NOT NULL,
 PRIMARY KEY(org,process_id,id), UNIQUE(org,process_id,name),
 FOREIGN KEY(org,process_id) REFERENCES nexora_core.processes(org,id)
);
CREATE TABLE nexora_core.process_catalog_links(
 org integer NOT NULL, process_id text NOT NULL, object_id text NOT NULL,
 relation text NOT NULL CHECK(relation IN ('supports','uses','produces','governs')),
 reason text NOT NULL, actor text NOT NULL, created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(org,process_id,object_id), FOREIGN KEY(org,process_id) REFERENCES nexora_core.processes(org,id),
 FOREIGN KEY(org,object_id) REFERENCES nexora_core.catalog_objects(org,id)
);
CREATE INDEX process_catalog_object ON nexora_core.process_catalog_links(org,object_id);
-- Positions, not people. One A, at least one R. Position validity checked transactionally in API;
-- no automatic RBAC access or approval from a matrix assignment.
CREATE TABLE nexora_core.service_raci(
 org integer NOT NULL, service_id text NOT NULL, process_id text NOT NULL, activity_id text NOT NULL,
 roles jsonb NOT NULL, reason text NOT NULL, actor text NOT NULL, updated_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(org,service_id,process_id,activity_id),
 FOREIGN KEY(org,process_id,service_id) REFERENCES nexora_core.process_catalog_links(org,process_id,object_id),
 FOREIGN KEY(org,process_id,activity_id) REFERENCES nexora_core.process_activities(org,process_id,id)
);
CREATE TABLE nexora_core.catalog_risks(
 org integer NOT NULL REFERENCES nexora_core.organizations, id text NOT NULL,
 title text NOT NULL, scenario text NOT NULL, consequence text NOT NULL, owner_position integer NOT NULL,
 likelihood integer NOT NULL CHECK(likelihood BETWEEN 1 AND 5), impact integer NOT NULL CHECK(impact BETWEEN 1 AND 5),
 treatment text NOT NULL CHECK(treatment IN ('pending','reduce','avoid','share','retain')),
 treatment_plan text NOT NULL, residual_likelihood integer CHECK(residual_likelihood BETWEEN 1 AND 5),
 residual_impact integer CHECK(residual_impact BETWEEN 1 AND 5), review_date date,
 revision integer NOT NULL DEFAULT 1, actor text NOT NULL, updated_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(org,id), CHECK((residual_likelihood IS NULL)=(residual_impact IS NULL))
);
CREATE TABLE nexora_core.risk_catalog_links(
 org integer NOT NULL, risk_id text NOT NULL, object_id text NOT NULL,
 PRIMARY KEY(org,risk_id,object_id), FOREIGN KEY(org,risk_id) REFERENCES nexora_core.catalog_risks(org,id),
 FOREIGN KEY(org,object_id) REFERENCES nexora_core.catalog_objects(org,id)
);
CREATE INDEX risk_catalog_object ON nexora_core.risk_catalog_links(org,object_id);
CREATE TABLE nexora_core.governance_history(
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 org integer NOT NULL REFERENCES nexora_core.organizations, domain text NOT NULL, target text NOT NULL,
 operation text NOT NULL, previous jsonb, current_value jsonb, reason text NOT NULL, actor text NOT NULL,
 at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX governance_history_target ON nexora_core.governance_history(org,domain,target,id DESC);
-- Risk criteria are organization-specific; old assessments retain the selected version.
CREATE TABLE nexora_core.risk_policy_versions(
 org integer NOT NULL REFERENCES nexora_core.organizations, version integer NOT NULL CHECK(version>=2),
 criteria jsonb NOT NULL, actor text NOT NULL, reason text NOT NULL, created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(org,version)
);
ALTER TABLE nexora_core.catalog_risks ADD COLUMN criteria_version integer NOT NULL DEFAULT 1 CHECK(criteria_version>=1);
