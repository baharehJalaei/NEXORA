-- Shared workflow engine. Every version and execution belongs to exactly one organization.
CREATE TABLE nexora_core.workflow_versions(
 org integer NOT NULL REFERENCES nexora_core.organizations, workflow_id text NOT NULL,
 version integer NOT NULL CHECK(version>0), revision integer NOT NULL DEFAULT 1,
 status text NOT NULL CHECK(status IN ('draft','review','published')),
 name text NOT NULL, process_id text, definition jsonb NOT NULL,
 author integer NOT NULL, reviewer integer, reason text NOT NULL,
 updated_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(org,workflow_id,version),
 FOREIGN KEY(org,author) REFERENCES nexora_core.people(org,id),
 FOREIGN KEY(org,reviewer) REFERENCES nexora_core.people(org,id),
 FOREIGN KEY(org,process_id) REFERENCES nexora_core.processes(org,id)
);
CREATE UNIQUE INDEX workflow_one_unpublished ON nexora_core.workflow_versions(org,workflow_id) WHERE status!='published';
CREATE TABLE nexora_core.workflow_runs(
 org integer NOT NULL, id text NOT NULL, workflow_id text NOT NULL, version integer NOT NULL,
 title text NOT NULL, started_by integer NOT NULL, state text NOT NULL,
 node_id text NOT NULL, variables jsonb NOT NULL DEFAULT '{}', context jsonb NOT NULL DEFAULT '[]',
 created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(org,id), FOREIGN KEY(org,workflow_id,version) REFERENCES nexora_core.workflow_versions(org,workflow_id,version),
 FOREIGN KEY(org,started_by) REFERENCES nexora_core.people(org,id),
 CHECK(state IN ('running','completed','rejected'))
);
CREATE TABLE nexora_core.workflow_tasks(
 org integer NOT NULL, id text NOT NULL, run_id text NOT NULL, node_id text NOT NULL,
 kind text NOT NULL CHECK(kind IN ('human','approval')), assignee_type text NOT NULL CHECK(assignee_type IN ('group','position')),
 assignee integer NOT NULL, state text NOT NULL CHECK(state IN ('pending','complete','approve','reject')),
 created_at timestamptz NOT NULL DEFAULT now(), due_at timestamptz NOT NULL, handled_by integer,
 handled_at timestamptz, reason text, response jsonb,
 PRIMARY KEY(org,id), FOREIGN KEY(org,run_id) REFERENCES nexora_core.workflow_runs(org,id),
 FOREIGN KEY(org,handled_by) REFERENCES nexora_core.people(org,id)
);
CREATE UNIQUE INDEX workflow_pending_task ON nexora_core.workflow_tasks(org,run_id) WHERE state='pending';
CREATE TABLE nexora_core.workflow_events(
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, org integer NOT NULL REFERENCES nexora_core.organizations,
 workflow_id text NOT NULL, version integer NOT NULL, run_id text, node_id text,
 actor integer NOT NULL, action text NOT NULL, detail jsonb NOT NULL DEFAULT '{}', at timestamptz NOT NULL DEFAULT now(),
 FOREIGN KEY(org,workflow_id,version) REFERENCES nexora_core.workflow_versions(org,workflow_id,version),
 FOREIGN KEY(org,run_id) REFERENCES nexora_core.workflow_runs(org,id), FOREIGN KEY(org,actor) REFERENCES nexora_core.people(org,id)
);
CREATE INDEX workflow_run_events ON nexora_core.workflow_events(org,run_id,id);
