-- +goose Up
-- Chaves de assinatura de um tenant (veja ADR 0007). A tabela só recebe
-- inserções: a situação de cada chave (pendente, ativa, substituída, expirada)
-- decorre de activates_at dela e da chave que a substitui. A chave privada fica
-- cifrada com a chave mestra do ambiente, presa ao tenant e ao id.
CREATE TABLE signing_keys (
  tenant_id uuid NOT NULL CONSTRAINT signing_keys_tenant_id_fkey REFERENCES tenants (id),
  id uuid NOT NULL,
  algorithm text NOT NULL CONSTRAINT signing_keys_algorithm_check CHECK (algorithm IN ('RS256')),
  -- json, e não jsonb, para devolver o JWK byte a byte como foi gravado.
  public_jwk json NOT NULL,
  sealed_private_key bytea NOT NULL,
  -- A chave que esta substitui; nula na primeira chave do tenant.
  replaces uuid,
  created_at timestamptz NOT NULL,
  activates_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, id),
  CONSTRAINT signing_keys_replaces_fkey FOREIGN KEY (tenant_id, replaces) REFERENCES signing_keys (tenant_id, id),
  -- Cada chave tem uma só sucessora, e cada tenant uma só primeira chave: de
  -- duas rotações concorrentes que leram as mesmas chaves, só uma grava.
  CONSTRAINT signing_keys_replaces_key UNIQUE NULLS NOT DISTINCT (tenant_id, replaces)
);

-- Row-Level Security do ADR 0005: a transação só enxerga e só grava chaves do
-- tenant em app.tenant_id. O subselect avalia o tenant uma vez por query.
ALTER TABLE signing_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE signing_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON signing_keys
  USING (tenant_id = (SELECT nullif(current_setting('app.tenant_id', true), '')::uuid))
  WITH CHECK (tenant_id = (SELECT nullif(current_setting('app.tenant_id', true), '')::uuid));

-- Sem UPDATE nem DELETE: a rotação só insere.
GRANT SELECT, INSERT ON signing_keys TO authenticator_app;

-- +goose Down
DROP TABLE signing_keys;
