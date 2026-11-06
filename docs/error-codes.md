# Códigos de erro da API

Toda resposta de erro tem o formato `{"error":"<código>"}`. O código é o contrato com quem consome a API: é ele que um frontend traduz numa mensagem para o usuário. Mudar ou remover um código é uma mudança incompatível (veja a [ADR 0009](adr/0009-codigos-de-erro.md)).

## Todas as APIs

| Código | Status | Quando acontece |
|---|---|---|
| `internal_error` | 500 | erro inesperado no servidor |
| `invalid_json` | 400 | o corpo não é um objeto JSON válido, só com os campos esperados |
| `invalid_pagination` | 400 | o cursor ou o limite da listagem são inválidos |
| `name_required` | 400 | o nome está vazio |
| `name_too_long` | 400 | o nome tem mais de 100 caracteres |
| `invalid_name` | 400 | o nome tem caracteres de controle, como quebras de linha |

## Tenants

| Código | Status | Quando acontece |
|---|---|---|
| `slug_too_short` | 400 | o slug tem menos de 3 caracteres |
| `slug_too_long` | 400 | o slug tem mais de 63 caracteres |
| `invalid_slug` | 400 | o slug usa algo além de letras minúsculas, dígitos e hífens, ou não começa por letra |
| `slug_taken` | 409 | o slug já é usado por outro tenant |
| `tenant_not_found` | 404 | o tenant não existe |
| `tenant_conflict` | 409 | outra requisição alterou o tenant ao mesmo tempo |

## Usuários

| Código | Status | Quando acontece |
|---|---|---|
| `email_too_long` | 400 | o e-mail tem mais de 254 caracteres, ou mais de 64 antes do `@` |
| `invalid_email` | 400 | o e-mail não tem o formato `nome@dominio` |
| `email_taken` | 409 | o e-mail já é usado por outro usuário do tenant |
| `password_too_short` | 400 | a senha tem menos de 15 caracteres |
| `password_too_long` | 400 | a senha tem mais de 128 caracteres |
| `password_invalid_characters` | 400 | a senha tem caracteres de controle, como quebras de linha |
| `user_not_found` | 404 | o usuário não existe no tenant |
| `tenant_not_found` | 404 | o tenant não existe |

## Clients

| Código | Status | Quando acontece |
|---|---|---|
| `invalid_client_type` | 400 | o tipo não é `confidential` nem `public` |
| `grant_types_required` | 400 | a lista de grants está vazia |
| `unknown_grant_type` | 400 | um grant não é `authorization_code`, `client_credentials` nem `refresh_token` |
| `duplicate_grant_type` | 400 | um grant está repetido |
| `invalid_redirect_uri` | 400 | a redirect URI não é https, http em 127.0.0.1 ou [::1], nem um esquema de app em domínio reverso, ou tem fragmento |
| `too_many_redirect_uris` | 400 | o client tem mais de 10 redirect URIs |
| `duplicate_redirect_uri` | 400 | uma redirect URI está repetida |
| `public_client_credentials_not_allowed` | 400 | um client do tipo `public` pediu `client_credentials`, que exige segredo |
| `redirect_uri_required` | 400 | `authorization_code` veio sem redirect URI |
| `redirect_uri_not_allowed` | 400 | redirect URIs vieram sem `authorization_code` |
| `refresh_token_requires_authorization_code` | 400 | `refresh_token` veio sem `authorization_code` |
| `invalid_secret_grace` | 400 | o período de graça está fora de 0 a 7 dias |
| `public_client` | 409 | um client do tipo `public` não tem segredo para rotacionar |
| `client_not_found` | 404 | o client não existe no tenant |
| `client_conflict` | 409 | outra requisição alterou o client ao mesmo tempo |
| `tenant_not_found` | 404 | o tenant não existe |
