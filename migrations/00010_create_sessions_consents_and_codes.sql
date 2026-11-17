-- +goose Up
-- Sessões de login, consentimentos lembrados e códigos de autorização (veja
-- ADR 0010). Os cookies de sessão e os códigos ficam só como SHA-256. As
-- sessões e os códigos vencidos são apagados a cada linha nova do tenant.
CREATE TABLE login_sessions (
  tenant_id uuid NOT NULL CONSTRAINT login_sessions_tenant_id_fkey REFERENCES tenants (id),
  hash bytea NOT NULL,
  user_id uuid NOT NULL,
  auth_time timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, hash)
);

CREATE INDEX login_sessions_expires_at_idx ON login_sessions (tenant_id, expires_at);

-- Um consentimento por usuário, client e API, com as permissões já aprovadas.
CREATE TABLE consents (
  tenant_id uuid NOT NULL CONSTRAINT consents_tenant_id_fkey REFERENCES tenants (id),
  user_id uuid NOT NULL,
  client_id uuid NOT NULL,
  resource text NOT NULL,
  scope text NOT NULL,
  updated_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, user_id, client_id, resource)
);

CREATE TABLE authorization_codes (
  tenant_id uuid NOT NULL CONSTRAINT authorization_codes_tenant_id_fkey REFERENCES tenants (id),
  hash bytea NOT NULL,
  client_id uuid NOT NULL,
  user_id uuid NOT NULL,
  redirect_uri text NOT NULL,
  resource text NOT NULL,
  scope text NOT NULL,
  code_challenge text NOT NULL,
  auth_time timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, hash)
);

CREATE INDEX authorization_codes_expires_at_idx ON authorization_codes (tenant_id, expires_at);

-- Row-Level Security do ADR 0005.
ALTER TABLE login_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE login_sessions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON login_sessions
  USING (tenant_id = (SELECT nullif(current_setting('app.tenant_id', true), '')::uuid))
  WITH CHECK (tenant_id = (SELECT nullif(current_setting('app.tenant_id', true), '')::uuid));

ALTER TABLE consents ENABLE ROW LEVEL SECURITY;
ALTER TABLE consents FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON consents
  USING (tenant_id = (SELECT nullif(current_setting('app.tenant_id', true), '')::uuid))
  WITH CHECK (tenant_id = (SELECT nullif(current_setting('app.tenant_id', true), '')::uuid));

ALTER TABLE authorization_codes ENABLE ROW LEVEL SECURITY;
ALTER TABLE authorization_codes FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON authorization_codes
  USING (tenant_id = (SELECT nullif(current_setting('app.tenant_id', true), '')::uuid))
  WITH CHECK (tenant_id = (SELECT nullif(current_setting('app.tenant_id', true), '')::uuid));

GRANT SELECT, INSERT, DELETE ON login_sessions TO authenticator_app;
GRANT SELECT, INSERT, UPDATE ON consents TO authenticator_app;
-- O código sai do banco no DELETE ... RETURNING que o resgata.
GRANT SELECT, INSERT, DELETE ON authorization_codes TO authenticator_app;

-- +goose Down
DROP TABLE authorization_codes;
DROP TABLE consents;
DROP TABLE login_sessions;
