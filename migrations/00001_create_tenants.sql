-- +goose Up
-- Única tabela global, sem Row-Level Security (ADR 0005): o slug da URL é
-- traduzido no tenant antes de se saber qual tenant é.
CREATE TABLE tenants (
  id uuid PRIMARY KEY,
  slug text NOT NULL CONSTRAINT tenants_slug_key UNIQUE,
  name text NOT NULL,
  status text NOT NULL CHECK (status IN ('active', 'disabled')),
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL
);

-- Sem DELETE: a v1 não apaga tenants, só os desativa.
GRANT SELECT, INSERT, UPDATE ON tenants TO authenticator_app;

-- +goose Down
DROP TABLE tenants;
