-- +goose Up
-- Pedidos de autorização em andamento, do /authorize até o código (veja ADR
-- 0010). Os tokens opacos (cookie do pedido, desafio, verificador) ficam só
-- como SHA-256. Um pedido vive 10 minutos e é apagado quando termina; os
-- vencidos são apagados a cada pedido novo do tenant.
CREATE TABLE authorization_requests (
  tenant_id uuid NOT NULL CONSTRAINT authorization_requests_tenant_id_fkey REFERENCES tenants (id),
  id uuid NOT NULL,
  client_id uuid NOT NULL,
  redirect_uri text NOT NULL,
  scope text NOT NULL,
  resource text NOT NULL,
  state text NOT NULL,
  code_challenge text NOT NULL,
  binding_hash bytea NOT NULL,
  stage text NOT NULL CONSTRAINT authorization_requests_stage_check
    CHECK (stage IN ('started', 'login', 'login_accepted', 'consent', 'consent_answered')),
  -- O desafio e o verificador do passo atual; nulos quando o passo não tem.
  challenge_hash bytea,
  verifier_hash bytea,
  -- O usuário, depois do login.
  user_id uuid,
  auth_time timestamptz,
  granted_scope text NOT NULL,
  consented boolean NOT NULL,
  created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, id),
  CONSTRAINT authorization_requests_challenge_key UNIQUE (tenant_id, challenge_hash),
  CONSTRAINT authorization_requests_verifier_key UNIQUE (tenant_id, verifier_hash)
);

CREATE INDEX authorization_requests_expires_at_idx ON authorization_requests (tenant_id, expires_at);

-- Row-Level Security do ADR 0005.
ALTER TABLE authorization_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE authorization_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON authorization_requests
  USING (tenant_id = (SELECT nullif(current_setting('app.tenant_id', true), '')::uuid))
  WITH CHECK (tenant_id = (SELECT nullif(current_setting('app.tenant_id', true), '')::uuid));

GRANT SELECT, INSERT, UPDATE, DELETE ON authorization_requests TO authenticator_app;

-- +goose Down
DROP TABLE authorization_requests;
