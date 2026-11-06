-- +goose Up
-- APIs (resource servers) de um tenant e as permissões que cada uma declara
-- (veja ADR 0006). As permissões ficam na própria linha: uma API tem poucas, e
-- assim a gravação fica sob o mesmo lock otimista de updated_at.
CREATE TABLE apis (
  tenant_id uuid NOT NULL CONSTRAINT apis_tenant_id_fkey REFERENCES tenants (id),
  id uuid NOT NULL,
  audience text NOT NULL,
  name text NOT NULL,
  permissions text[] NOT NULL,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, id),
  CONSTRAINT apis_audience_key UNIQUE (tenant_id, audience)
);

-- Row-Level Security do ADR 0005: a transação só enxerga e só grava APIs do
-- tenant em app.tenant_id. O subselect avalia o tenant uma vez por query.
ALTER TABLE apis ENABLE ROW LEVEL SECURITY;
ALTER TABLE apis FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON apis
  USING (tenant_id = (SELECT nullif(current_setting('app.tenant_id', true), '')::uuid))
  WITH CHECK (tenant_id = (SELECT nullif(current_setting('app.tenant_id', true), '')::uuid));

-- UPDATE serve à adição de permissões. Sem DELETE: a v1 não apaga APIs.
GRANT SELECT, INSERT, UPDATE ON apis TO authenticator_app;

-- +goose Down
DROP TABLE apis;
