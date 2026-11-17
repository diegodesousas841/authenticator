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

## Administração

Toda rota `/admin/...`, de qualquer contexto, exige `Authorization: Bearer` com um access token do tenant de sistema para a API admin (veja a [ADR 0011](adr/0011-api-admin-com-tokens-do-tenant-de-sistema.md)). Sem ele, a rota nem é chamada, e a resposta traz o desafio `WWW-Authenticate: Bearer` do RFC 6750.

| Código | Status | Quando acontece |
|---|---|---|
| `invalid_token` | 401 | falta o token, a assinatura não confere com o JWKS do tenant de sistema, ele venceu, é de outro tenant ou de outra API, ou o tenant de sistema não existe |
| `insufficient_scope` | 403 | o token não tem a permissão `admin:manage` |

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

## Token

`POST /t/<slug>/token`, abaixo do issuer. Os códigos são os do RFC 6749 e do RFC 8707, que as bibliotecas cliente de OAuth já reconhecem. Nenhuma resposta fica em cache (`Cache-Control: no-store`).

| Código | Status | Quando acontece |
|---|---|---|
| `invalid_request` | 400 | o corpo não é `application/x-www-form-urlencoded`, falta o `grant_type`, um parâmetro além do `resource` se repete, ou o client usou o Basic e mandou o segredo, ou outro `client_id`, no corpo |
| `unsupported_grant_type` | 400 | o `grant_type` não é `client_credentials`, `authorization_code` nem `refresh_token` |
| `invalid_client` | 401 | falta o `client_id`, o client não existe, o segredo está errado ou vencido, um `public` pediu `client_credentials` ou um `confidential` veio sem segredo. Com o Basic, a resposta traz `WWW-Authenticate` |
| `unauthorized_client` | 400 | o client não tem o grant pedido |
| `invalid_grant` | 400 | o código não existe, já foi usado, venceu, é de outro client ou de outro `redirect_uri`, ou o `code_verifier` não confere; ou o refresh não existe, foi revogado, é de outro client, a família venceu, ou ele já foi usado, o que revoga a família inteira |
| `invalid_target` | 400 | o `resource` falta, se repete, não é uma URI absoluta sem fragmento ou não é o audience de uma API do tenant; no refresh, ele pode faltar, mas, se vier, é a API da família |
| `invalid_scope` | 400 | o `scope` foge da sintaxe do RFC 6749, ou o token não teria nenhuma permissão: os papéis do client não dão nada do que foi pedido, ou do padrão quando o `scope` falta; no refresh, o `scope` pede uma permissão fora da família, ou o usuário não tem mais nenhuma |
| `tenant_not_found` | 404 | o slug não é de um tenant ativo |
| `signing_key_not_found` | 503 | o tenant ainda não tem chave que assine; crie a primeira com `POST /admin/tenants/{id}/keys` |

## Revogação e introspecção

`POST /t/<slug>/revoke` (RFC 7009) e `POST /t/<slug>/introspect` (RFC 7662), abaixo do issuer, com o mesmo formulário e as mesmas formas de autenticar o client do `/token`. O `/revoke` responde 200 sem corpo, inclusive para um token desconhecido, de outro client ou malformado. O `/introspect` responde 200 com `{"active":false}` para todo token que não está ativo para o client.

| Código | Status | Quando acontece |
|---|---|---|
| `invalid_request` | 400 | o corpo não é `application/x-www-form-urlencoded`, falta o `token`, um parâmetro se repete, ou o client usou duas formas de se autenticar |
| `invalid_client` | 401 | falta o `client_id`, o client não existe, o segredo está errado ou vencido, um `confidential` veio sem segredo, ou um `public` chamou o `/introspect`. Com o Basic, a resposta traz `WWW-Authenticate` |
| `unsupported_token_type` | 400 | o `/revoke` recebeu um access token, que é um JWT sem estado e só deixa de valer no `exp` |
| `tenant_not_found` | 404 | o slug não é de um tenant ativo |

## Autorização

`GET /t/<slug>/authorize` e `GET /t/<slug>/authorize/resume`, que o navegador visita (veja a [ADR 0010](adr/0010-login-e-consentimento-em-frontend-externo.md)). Os erros abaixo respondem em JSON, sem redirecionar, porque não há um `redirect_uri` em que confiar. Os demais voltam ao `redirect_uri` do client como `?error=<código>&state=...&iss=...`: `invalid_request` (inclusive um `state` ou `nonce` malformado), `unauthorized_client`, `unsupported_response_type`, `invalid_scope`, `invalid_target` (o `resource` só pode faltar num pedido com `openid`) e `access_denied`.

| Código | Status | Quando acontece |
|---|---|---|
| `invalid_request` | 400 | um parâmetro além do `resource` se repete |
| `invalid_client` | 400 | o `client_id` não é de um client do tenant |
| `invalid_redirect_uri` | 400 | o `redirect_uri` falta ou não é um dos registrados no client |
| `authorization_request_not_found` | 404 | o verificador da volta não existe, já foi usado ou veio sem o cookie do navegador que começou o pedido |
| `authorization_request_expired` | 410 | o pedido passou de 10 minutos; o client precisa começar de novo |
| `tenant_not_found` | 404 | o slug não é de um tenant ativo |

## UserInfo

`GET` ou `POST /t/<slug>/userinfo`, abaixo do issuer, com o access token em `Authorization: Bearer`. Os erros são os do RFC 6750 e trazem o desafio `WWW-Authenticate: Bearer`. Nenhuma resposta fica em cache.

| Código | Status | Quando acontece |
|---|---|---|
| `invalid_token` | 401 | falta o token, a assinatura não confere com o JWKS, ele é de outro issuer, venceu, ou o usuário não existe mais |
| `insufficient_scope` | 403 | o token não tem `openid` |
| `tenant_not_found` | 404 | o slug não é de um tenant ativo |

## Login e consentimento

API JSON do frontend em `/t/<slug>/login-requests/<desafio>` e `/t/<slug>/consent-requests/<desafio>`, com CORS só para as origens de `LOGIN_UI_URL` e `CONSENT_UI_URL`.

| Código | Status | Quando acontece |
|---|---|---|
| `invalid_json` | 400 | o corpo não é o objeto esperado; no consentimento, falta o `accept` |
| `invalid_credentials` | 401 | o e-mail ou a senha estão errados |
| `authorization_request_not_found` | 404 | o desafio não existe, é de outro passo ou já foi usado |
| `authorization_request_expired` | 410 | o pedido passou de 10 minutos |
| `tenant_not_found` | 404 | o slug não é de um tenant ativo |
