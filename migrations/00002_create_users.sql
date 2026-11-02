-- +goose Up
-- Usuários de um tenant. A chave primária e o e-mail único começam por
-- tenant_id, e a chave estrangeira impede usuário de tenant inexistente.
CREATE TABLE users (
  tenant_id uuid NOT NULL CONSTRAINT users_tenant_id_fkey REFERENCES tenants (id),
  id uuid NOT NULL,
  email text NOT NULL,
  name text NOT NULL,
  password_hash text NOT NULL,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, id),
  CONSTRAINT users_email_key UNIQUE (tenant_id, email)
);

-- Row-Level Security do ADR 0005: a transação só enxerga e só grava usuários
-- do tenant em app.tenant_id. O subselect calcula o tenant uma vez por query.
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE users FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON users
  USING (tenant_id = (SELECT nullif(current_setting('app.tenant_id', true), '')::uuid))
  WITH CHECK (tenant_id = (SELECT nullif(current_setting('app.tenant_id', true), '')::uuid));

-- Só SELECT e INSERT: a v1 ainda não altera nem apaga usuários.
GRANT SELECT, INSERT ON users TO authenticator_app;

-- +goose Down
DROP TABLE users;
