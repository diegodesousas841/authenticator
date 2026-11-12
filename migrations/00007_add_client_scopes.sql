-- +goose Up
-- Scopes permitidos e padrão de um client, como <api_id>/<permissão> (veja ADR
-- 0006). Ficam na própria linha, sob o mesmo lock otimista de updated_at. Sem
-- chave estrangeira: a aplicação os confere no contexto access ao gravar, e uma
-- permissão não sai da API na v1.
ALTER TABLE clients
  ADD COLUMN allowed_scopes text[] NOT NULL DEFAULT '{}',
  ADD COLUMN default_scopes text[] NOT NULL DEFAULT '{}';

-- +goose Down
ALTER TABLE clients
  DROP COLUMN allowed_scopes,
  DROP COLUMN default_scopes;
