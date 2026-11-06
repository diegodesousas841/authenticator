-- +goose Up
-- Clients OAuth de um tenant (veja ADR 0007 e ADR 0008). Os segredos ficam na
-- própria linha: um client tem no máximo dois, o atual e o anterior a uma
-- rotação, e assim a edição e a rotação gravam uma linha só, sob o mesmo lock
-- otimista de updated_at.
CREATE TABLE clients (
  tenant_id uuid NOT NULL CONSTRAINT clients_tenant_id_fkey REFERENCES tenants (id),
  id uuid NOT NULL,
  name text NOT NULL,
  type text NOT NULL CONSTRAINT clients_type_check CHECK (type IN ('confidential', 'public')),
  grant_types text[] NOT NULL,
  redirect_uris text[] NOT NULL,
  secret_hash text,
  previous_secret_hash text,
  previous_secret_expires_at timestamptz,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, id),
  -- Só o client do tipo confidential tem segredo.
  CONSTRAINT clients_secret_check CHECK ((type = 'confidential') = (secret_hash IS NOT NULL)),
  -- O segredo anterior sempre tem prazo e só existe ao lado de um atual.
  CONSTRAINT clients_previous_secret_check CHECK (
    (previous_secret_hash IS NULL) = (previous_secret_expires_at IS NULL)
    AND (previous_secret_hash IS NULL OR secret_hash IS NOT NULL)
  )
);

-- Row-Level Security do ADR 0005: a transação só enxerga e só grava clients
-- do tenant em app.tenant_id. O subselect avalia o tenant uma vez por query.
ALTER TABLE clients ENABLE ROW LEVEL SECURITY;
ALTER TABLE clients FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON clients
  USING (tenant_id = (SELECT nullif(current_setting('app.tenant_id', true), '')::uuid))
  WITH CHECK (tenant_id = (SELECT nullif(current_setting('app.tenant_id', true), '')::uuid));

-- UPDATE serve à edição e à rotação de segredo. Sem DELETE: a v1 não apaga
-- clients.
GRANT SELECT, INSERT, UPDATE ON clients TO authenticator_app;

-- +goose Down
DROP TABLE clients;
