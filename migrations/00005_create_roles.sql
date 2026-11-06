-- +goose Up
-- Papéis de um tenant (veja ADR 0006). As permissões ficam na própria linha,
-- como <api_id>/<permissão>: um papel é gravado inteiro, sob o mesmo lock
-- otimista de updated_at. Uma permissão não sai da API na v1, então nenhuma
-- entrada fica apontando para algo que sumiu.
CREATE TABLE roles (
  tenant_id uuid NOT NULL CONSTRAINT roles_tenant_id_fkey REFERENCES tenants (id),
  id uuid NOT NULL,
  name text NOT NULL,
  permissions text[] NOT NULL,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, id),
  CONSTRAINT roles_name_key UNIQUE (tenant_id, name)
);

-- Row-Level Security do ADR 0005: a transação só enxerga e só grava papéis do
-- tenant em app.tenant_id. O subselect avalia o tenant uma vez por query.
ALTER TABLE roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE roles FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON roles
  USING (tenant_id = (SELECT nullif(current_setting('app.tenant_id', true), '')::uuid))
  WITH CHECK (tenant_id = (SELECT nullif(current_setting('app.tenant_id', true), '')::uuid));

-- UPDATE serve à edição. Sem DELETE: a v1 não apaga papéis.
GRANT SELECT, INSERT, UPDATE ON roles TO authenticator_app;

-- +goose Down
DROP TABLE roles;
