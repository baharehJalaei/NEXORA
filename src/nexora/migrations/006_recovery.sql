-- Offline local-account recovery. No plaintext recovery code is stored.
CREATE TABLE nexora_core.password_recovery(
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 org integer NOT NULL,
 person integer NOT NULL,
 request_ref text NOT NULL UNIQUE,
 state text NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','issued','rejected','used','cancelled')),
 created timestamptz NOT NULL DEFAULT now(),
 reviewer text, reason text,
 decided timestamptz,
 code_hash text, expires timestamptz,
 credential_updated timestamptz NOT NULL,
 FOREIGN KEY(org,person) REFERENCES nexora_core.people(org,id),
 CHECK((state='issued')=(code_hash IS NOT NULL AND expires IS NOT NULL))
);
CREATE INDEX recovery_org ON nexora_core.password_recovery(org,created DESC);
CREATE UNIQUE INDEX recovery_open ON nexora_core.password_recovery(person) WHERE state IN ('pending','issued');
