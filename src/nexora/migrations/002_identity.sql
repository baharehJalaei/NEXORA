-- One customer per deployment. An organization is the single root of the unit tree.
CREATE TABLE nexora_core.units (
    id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name text NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 100),
    parent integer REFERENCES nexora_core.units(id),
    CHECK (id <> parent)
);
CREATE UNIQUE INDEX one_organization ON nexora_core.units ((1)) WHERE parent IS NULL;
CREATE UNIQUE INDEX unit_siblings ON nexora_core.units (parent, lower(name));

CREATE TABLE nexora_core.people (
    id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name text NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 100),
    username text UNIQUE NOT NULL CHECK (username ~ '^[a-z0-9][a-z0-9_.-]{2,47}$'),
    unit integer NOT NULL REFERENCES nexora_core.units(id),
    active boolean NOT NULL
);
CREATE TABLE nexora_core.access_groups (
    id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name text NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 100),
    active boolean NOT NULL
);
CREATE UNIQUE INDEX group_name ON nexora_core.access_groups (lower(name));
CREATE TABLE nexora_core.group_edges (
    child integer REFERENCES nexora_core.access_groups(id),
    parent integer REFERENCES nexora_core.access_groups(id),
    PRIMARY KEY (child, parent), CHECK (child <> parent)
);
CREATE TABLE nexora_core.memberships (
    person integer REFERENCES nexora_core.people(id),
    group_id integer REFERENCES nexora_core.access_groups(id),
    PRIMARY KEY (person, group_id)
);
CREATE INDEX group_members ON nexora_core.memberships (group_id);
CREATE TABLE nexora_core.roles (
    id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    code text UNIQUE NOT NULL,
    name text UNIQUE NOT NULL,
    permissions text[] NOT NULL
);
CREATE TABLE nexora_core.group_roles (
    group_id integer REFERENCES nexora_core.access_groups(id),
    role_id integer REFERENCES nexora_core.roles(id),
    PRIMARY KEY (group_id, role_id)
);
CREATE TABLE nexora_core.identity_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at timestamptz NOT NULL DEFAULT clock_timestamp(),
    actor text NOT NULL, kind text NOT NULL, target integer NOT NULL,
    reason text NOT NULL, previous jsonb, current_value jsonb NOT NULL
);
-- Proposed permissions for development. Granting a role never activates a module.
INSERT INTO nexora_core.roles(code, name, permissions) VALUES
('soc_analyst','تحلیلگر امنیت','{soc.workspace.read}'),
('soc_lead','سرپرست عملیات امنیت','{soc.workspace.read,soc.review}'),
('hardening_engineer','کارشناس سخت‌سازی','{hardening.workspace.read,hardening.package.prepare}'),
('pentester','کارشناس ارزیابی امنیت','{pentest.workspace.read,pentest.finding.create}'),
('grc_analyst','تحلیلگر ریسک و انطباق','{grc.workspace.read,grc.risk.prepare}'),
('risk_owner','مالک ریسک','{grc.workspace.read,grc.risk.review}'),
('control_owner','مالک کنترل','{grc.workspace.read,grc.evidence.prepare}'),
('service_owner','مالک سرویس','{core.service.read}'),
('security_manager','مدیر امنیت','{soc.workspace.read,grc.workspace.read}'),
('automation_engineer','کارشناس خودکارسازی','{core.automation.read}'),
('platform_admin','مدیر پلتفرم','{core.identity.read}'),
('auditor','ممیز','{core.audit.read}');
