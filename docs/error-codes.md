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
| `invalid_scope` | 400 | um scope tem `api_id` ou `permission` malformados |
| `duplicate_scope` | 400 | um scope está repetido na lista |
| `too_many_scopes` | 400 | a lista tem mais de 200 scopes |
| `default_scope_not_allowed` | 400 | um scope padrão não está entre os permitidos |
| `unknown_scope` | 400 | um scope aponta para uma API ou permissão que não existe no tenant |
| `invalid_secret_grace` | 400 | o período de graça está fora de 0 a 7 dias |
| `public_client` | 409 | um client do tipo `public` não tem segredo para rotacionar |
| `client_not_found` | 404 | o client não existe no tenant |
| `client_conflict` | 409 | outra requisição alterou o client ao mesmo tempo |
| `tenant_not_found` | 404 | o tenant não existe |

## Permissões

| Código | Status | Quando acontece |
|---|---|---|
| `invalid_audience` | 400 | o audience não é uma URL https, ou tem credenciais, query ou fragmento |
| `audience_too_long` | 400 | o audience tem mais de 255 caracteres |
| `audience_taken` | 409 | o audience já é usado por outra API do tenant |
| `invalid_permission` | 400 | a permissão não tem o formato `resource:action` |
| `permission_too_long` | 400 | a permissão tem mais de 100 caracteres |
| `duplicate_permission` | 400 | uma permissão está repetida na lista |
| `too_many_permissions` | 400 | a API passaria de 200 permissões |
| `permission_taken` | 409 | a API já declara a permissão |
| `api_not_found` | 404 | a API não existe no tenant |
| `api_conflict` | 409 | outra requisição alterou a API ao mesmo tempo |
| `invalid_api_id` | 400 | o `api_id` de uma permissão não é um UUID |
| `unknown_permission` | 400 | a API não declara a permissão |
| `duplicate_role_permission` | 400 | uma permissão está repetida no papel |
| `too_many_role_permissions` | 400 | o papel tem mais de 500 permissões |
| `role_not_found` | 404 | o papel não existe no tenant |
| `role_name_taken` | 409 | o nome já é usado por outro papel do tenant |
| `role_conflict` | 409 | outra requisição alterou o papel ao mesmo tempo |
| `invalid_subject_type` | 400 | o tipo do sujeito não é `user` nem `client` |
| `subject_not_found` | 404 | o usuário ou client não existe no tenant |
| `tenant_not_found` | 404 | o tenant não existe |

## Chaves de assinatura

| Código | Status | Quando acontece |
|---|---|---|
| `key_rotation_pending` | 409 | a chave da rotação anterior ainda não assina; espere a ativação dela |
| `key_rotation_conflict` | 409 | outra rotação do mesmo tenant terminou ao mesmo tempo |
| `tenant_not_found` | 404 | o tenant não existe |

## Issuer

Rotas públicas de cada tenant, abaixo de `/t/<slug>`, como `/jwks.json` e `/.well-known/openid-configuration`.

| Código | Status | Quando acontece |
|---|---|---|
| `tenant_not_found` | 404 | o slug não é de um tenant ativo |
