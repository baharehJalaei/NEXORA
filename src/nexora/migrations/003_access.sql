-- Keep v2 ids, memberships, timestamps and events. Empty installs retain the initial setup wizard.
CREATE TABLE nexora_core.organizations(
    id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    code text NOT NULL UNIQUE CHECK(code ~ '^[a-z][a-z0-9_-]{1,39}$'),
    name text NOT NULL
);
INSERT INTO nexora_core.organizations(code,name)
SELECT 'main',coalesce((SELECT name FROM nexora_core.units WHERE parent IS NULL),'سازمان اصلی');

ALTER TABLE nexora_core.units ADD COLUMN org integer NOT NULL DEFAULT 1 REFERENCES nexora_core.organizations;
ALTER TABLE nexora_core.people ADD COLUMN org integer NOT NULL DEFAULT 1 REFERENCES nexora_core.organizations;
ALTER TABLE nexora_core.access_groups ADD COLUMN org integer NOT NULL DEFAULT 1 REFERENCES nexora_core.organizations;
ALTER TABLE nexora_core.identity_events ADD COLUMN org integer NOT NULL DEFAULT 1 REFERENCES nexora_core.organizations;
ALTER TABLE nexora_core.units ALTER COLUMN org DROP DEFAULT, ADD UNIQUE(org,id);
ALTER TABLE nexora_core.people ALTER COLUMN org DROP DEFAULT, ADD UNIQUE(org,id);
ALTER TABLE nexora_core.access_groups ALTER COLUMN org DROP DEFAULT, ADD UNIQUE(org,id);
ALTER TABLE nexora_core.identity_events ALTER COLUMN org DROP DEFAULT;
ALTER TABLE nexora_core.units ADD FOREIGN KEY(org,parent) REFERENCES nexora_core.units(org,id);
ALTER TABLE nexora_core.people ADD FOREIGN KEY(org,unit) REFERENCES nexora_core.units(org,id);
DROP INDEX nexora_core.one_organization;
CREATE UNIQUE INDEX org_root ON nexora_core.units(org) WHERE parent IS NULL;
DROP INDEX nexora_core.group_name;
CREATE UNIQUE INDEX org_group ON nexora_core.access_groups(org,lower(name));
ALTER TABLE nexora_core.people DROP CONSTRAINT people_username_key, ADD UNIQUE(org,username);
ALTER TABLE nexora_core.memberships ADD COLUMN org integer NOT NULL DEFAULT 1;
ALTER TABLE nexora_core.memberships ALTER COLUMN org DROP DEFAULT,
 ADD FOREIGN KEY(org,person) REFERENCES nexora_core.people(org,id),
 ADD FOREIGN KEY(org,group_id) REFERENCES nexora_core.access_groups(org,id);
ALTER TABLE nexora_core.group_edges ADD COLUMN org integer NOT NULL DEFAULT 1;
ALTER TABLE nexora_core.group_edges ALTER COLUMN org DROP DEFAULT,
 ADD FOREIGN KEY(org,child) REFERENCES nexora_core.access_groups(org,id),
 ADD FOREIGN KEY(org,parent) REFERENCES nexora_core.access_groups(org,id);
ALTER TABLE nexora_core.roles ADD COLUMN org integer REFERENCES nexora_core.organizations;
ALTER TABLE nexora_core.roles DROP CONSTRAINT roles_name_key;
CREATE UNIQUE INDEX local_role_name ON nexora_core.roles(org,lower(name));
UPDATE nexora_core.roles SET permissions=ARRAY['core.identity.read','core.identity.manage'] WHERE code='platform_admin';

CREATE TABLE nexora_core.positions(
 id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY, org integer NOT NULL REFERENCES nexora_core.organizations,
 name text NOT NULL, unit integer NOT NULL, parent integer, active boolean NOT NULL,
 mode text NOT NULL CHECK(mode IN ('shared','single','exclusive')),
 capacity integer CHECK(capacity BETWEEN 1 AND 100000),
 CHECK(mode='shared' OR capacity IS NOT DISTINCT FROM 1),
 UNIQUE(org,id), UNIQUE(unit,name), CHECK(id<>parent),
 FOREIGN KEY(org,unit) REFERENCES nexora_core.units(org,id),
 FOREIGN KEY(org,parent) REFERENCES nexora_core.positions(org,id)
);
CREATE TABLE nexora_core.occupants(
 org integer NOT NULL, position_id integer NOT NULL, person integer NOT NULL,
 PRIMARY KEY(position_id,person),
 FOREIGN KEY(org,position_id) REFERENCES nexora_core.positions(org,id),
 FOREIGN KEY(org,person) REFERENCES nexora_core.people(org,id)
);
CREATE TABLE nexora_core.position_groups(
 org integer NOT NULL, position_id integer NOT NULL, group_id integer NOT NULL,
 PRIMARY KEY(position_id,group_id),
 FOREIGN KEY(org,position_id) REFERENCES nexora_core.positions(org,id),
 FOREIGN KEY(org,group_id) REFERENCES nexora_core.access_groups(org,id)
);
CREATE TABLE nexora_core.policies(
 id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY, org integer NOT NULL,
 name text NOT NULL, group_id integer NOT NULL, effect text CHECK(effect IN ('allow','deny')) NOT NULL,
 permission text NOT NULL, resource text NOT NULL, field text NOT NULL, active boolean NOT NULL,
 UNIQUE(org,name), FOREIGN KEY(org,group_id) REFERENCES nexora_core.access_groups(org,id)
);
CREATE TABLE nexora_core.credentials(
 person integer PRIMARY KEY REFERENCES nexora_core.people,
 digest text, method text NOT NULL CHECK(method IN ('local','ldap','disabled')),
 must_change boolean NOT NULL, updated timestamptz NOT NULL DEFAULT now(),
 CHECK((method='local')=(digest IS NOT NULL))
);
CREATE TABLE nexora_core.sessions(
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, person integer NOT NULL REFERENCES nexora_core.people,
 token_hash text NOT NULL UNIQUE, created timestamptz NOT NULL DEFAULT now(),
 last_seen timestamptz NOT NULL DEFAULT now(), revoked timestamptz, directory_groups integer[] NOT NULL
);
CREATE INDEX session_owner ON nexora_core.sessions(person);
CREATE TABLE nexora_core.auth_events(
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, org integer NOT NULL REFERENCES nexora_core.organizations,
 at timestamptz NOT NULL DEFAULT now(), actor text NOT NULL, action text NOT NULL, subject text NOT NULL
);
CREATE INDEX auth_recent ON nexora_core.auth_events(org,id DESC);
CREATE TABLE nexora_core.access_requests(
 id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY, org integer NOT NULL, person integer NOT NULL,
 group_id integer NOT NULL, reason text NOT NULL, created timestamptz NOT NULL DEFAULT now(),
 state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','approved','rejected')),
 reviewer text, decision_reason text, decided timestamptz,
 FOREIGN KEY(org,person) REFERENCES nexora_core.people(org,id),
 FOREIGN KEY(org,group_id) REFERENCES nexora_core.access_groups(org,id)
);
CREATE UNIQUE INDEX pending_membership ON nexora_core.access_requests(person,group_id) WHERE state='pending';
CREATE TABLE nexora_core.record_owners(
 org integer REFERENCES nexora_core.organizations, resource text, owner_role text NOT NULL,
 PRIMARY KEY(org,resource)
);

CREATE TABLE nexora_core.role_limits(
 org integer REFERENCES nexora_core.organizations, role_id integer REFERENCES nexora_core.roles,
 capacity integer NOT NULL CHECK(capacity BETWEEN 1 AND 100000), PRIMARY KEY(org,role_id)
);
