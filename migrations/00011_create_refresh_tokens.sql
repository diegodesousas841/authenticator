-- +goose Up
-- Famílias de refresh tokens: cada troca de código abre uma, e cada refresh
-- gira dentro dela (veja ADR 0007). Os refresh ficam só como SHA-256, e os já
-- usados continuam gravados para que um reuso seja reconhecido e revogue a
-- família. As famílias vencidas são apagadas a cada família nova do tenant,
-- com os refresh delas.
CREATE TABLE refresh_families (
  tenant_id uuid NOT NULL CONSTRAINT refresh_families_tenant_id_fkey REFERENCES tenants (id),
  id uuid NOT NULL,
  client_id uuid NOT NULL,
  user_id uuid NOT NULL,
  resource text NOT NULL,
  scope text NOT NULL,
  auth_time timestamptz NOT NULL,
  created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, id)
);

CREATE INDEX refresh_families_expires_at_idx ON refresh_families (tenant_id, expires_at);

CREATE TABLE refresh_tokens (
  tenant_id uuid NOT NULL,
  hash bytea NOT NULL,
  family_id uuid NOT NULL,
  created_at timestamptz NOT NULL,
  used boolean NOT NULL,
  PRIMARY KEY (tenant_id, hash),
  CONSTRAINT refresh_tokens_family_id_fkey FOREIGN KEY (tenant_id, family_id)
    REFERENCES refresh_families (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX refresh_tokens_family_id_idx ON refresh_tokens (tenant_id, family_id);

-- Row-Level Security do ADR 0005.
ALTER TABLE refresh_families ENABLE ROW LEVEL SECURITY;
ALTER TABLE refresh_families FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON refresh_families
  USING (tenant_id = (SELECT nullif(current_setting('app.tenant_id', true), '')::uuid))
  WITH CHECK (tenant_id = (SELECT nullif(current_setting('app.tenant_id', true), '')::uuid));

ALTER TABLE refresh_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE refresh_tokens FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON refresh_tokens
  USING (tenant_id = (SELECT nullif(current_setting('app.tenant_id', true), '')::uuid))
  WITH CHECK (tenant_id = (SELECT nullif(current_setting('app.tenant_id', true), '')::uuid));

-- Revogar é apagar a família; os refresh dela saem pela cascata.
GRANT SELECT, INSERT, DELETE ON refresh_families TO authenticator_app;
GRANT SELECT, INSERT, UPDATE ON refresh_tokens TO authenticator_app;

-- +goose Down
DROP TABLE refresh_tokens;
DROP TABLE refresh_families;
