-- +goose Up
-- Atribuições de papéis a usuários e clients (veja ADR 0006). subject_id não
-- tem chave estrangeira porque aponta para tabelas de contextos diferentes: a
-- aplicação confere o sujeito antes de gravar.
CREATE TABLE role_assignments (
  tenant_id uuid NOT NULL,
  role_id uuid NOT NULL,
  subject_type text NOT NULL CONSTRAINT role_assignments_subject_type_check CHECK (subject_type IN ('user', 'client')),
  subject_id uuid NOT NULL,
  created_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, role_id, subject_type, subject_id),
  CONSTRAINT role_assignments_role_fkey FOREIGN KEY (tenant_id, role_id) REFERENCES roles (tenant_id, id)
);

-- A emissão de token lê os papéis de um sujeito.
CREATE INDEX role_assignments_subject_idx ON role_assignments (tenant_id, subject_type, subject_id);

-- Row-Level Security do ADR 0005: a transação só enxerga e só grava atribuições
-- do tenant em app.tenant_id. O subselect avalia o tenant uma vez por query.
ALTER TABLE role_assignments ENABLE ROW LEVEL SECURITY;
ALTER TABLE role_assignments FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON role_assignments
  USING (tenant_id = (SELECT nullif(current_setting('app.tenant_id', true), '')::uuid))
  WITH CHECK (tenant_id = (SELECT nullif(current_setting('app.tenant_id', true), '')::uuid));

GRANT SELECT, INSERT, DELETE ON role_assignments TO authenticator_app;

-- +goose Down
DROP TABLE role_assignments;
