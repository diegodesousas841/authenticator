-- +goose Up
-- O nonce do OIDC vai do /authorize ao id_token: o pedido o guarda, e o código
-- o leva até a troca. Vazio quando o client não manda.
ALTER TABLE authorization_requests ADD COLUMN nonce text NOT NULL DEFAULT '';
ALTER TABLE authorization_codes ADD COLUMN nonce text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE authorization_codes DROP COLUMN nonce;
ALTER TABLE authorization_requests DROP COLUMN nonce;
