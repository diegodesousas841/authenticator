# Roadmap do authenticator

Plano de construção do servidor OAuth 2.1/OIDC multitenant. As decisões estão nos ADRs:

- [0005: multitenancy com RLS](adr/0005-multitenancy-rls.md);
- [0006: permissões em RBAC](adr/0006-modelo-de-permissoes-rbac.md);
- [0007: perfil OAuth](adr/0007-perfil-oauth.md);
- [0008: segredo de client](adr/0008-segredo-de-client.md);
- [0009: códigos de erro](adr/0009-codigos-de-erro.md);
- [0010: login e consentimento em frontend externo](adr/0010-login-e-consentimento-em-frontend-externo.md);
- [0011: API admin protegida pelos tokens do tenant de sistema](adr/0011-api-admin-com-tokens-do-tenant-de-sistema.md).

Cada linha da tabela de stacks é uma stack de PRs (veja [Tarefas grandes: stacks](../AGENTS.md#tarefas-grandes-stacks)), feita na ordem e de dentro para fora em cada contexto. Antes de cada stack, o agente detalha as camadas e espera concordância.

## Contextos

| Contexto | Responsabilidade |
|---|---|
| `tenant` | tenants (slug, nome, estado); a única tabela global |
| `identity` | usuários, credenciais (senha argon2id) e perfil (claims do OIDC) |
| `client` | clients OAuth: tipo (público ou confidencial), redirect URIs, segredo, grants e scopes permitidos |
| `access` | APIs (resource servers), permissões, papéis e atribuições (RBAC) |
| `oauth` | autorização, códigos, sessões de login, emissão e revogação de tokens, chaves de assinatura |

O `oauth` não importa os outros contextos. Ele declara portas (`ClientAuthenticator`, `UserAuthenticator`, `PermissionResolver`), e a infraestrutura dele as implementa chamando a `application` dos outros, como manda o [`AGENTS.md`](../AGENTS.md#regras-de-dependência).

## Stacks

| # | Stack | Camadas, na ordem | Entrega |
|---|---|---|---|
| 0 | `feat/tenancy-platform` | infra comum | papel de banco da aplicação (sem `BYPASSRLS`) no compose e no CI; helper de transação com `set_config` em `internal/platform/postgres`; teste de integração provando o isolamento |
| 1 | `feat/tenant-*` | domínio → aplicação → integração | CRUD de tenants na API admin; migração `tenants` |
| 2 | `feat/identity-*` | domínio → aplicação (porta `PasswordHasher`) → infra (`argon2`) → integração | cadastro de usuário e verificação de senha; migração `users` com RLS |
| 3 | `feat/client-*` | domínio → aplicação → integração | cadastro e edição de clients e rotação de segredo com período de graça (ADR 0008) |
| 4 | `feat/access-*` | domínio → aplicação → integração | APIs, permissões, papéis, atribuições e cálculo das permissões efetivas; scopes permitidos e padrão de cada client |
| 5 | `feat/oauth-keys-*` | domínio → aplicação (portas `KeySource`, `KeyGenerator`, `KeySealer`) → infra (`jose`, `aesgcm`, `postgres`, `http`) → integração | chave por tenant, cifrada; rotação; `/jwks.json` e discovery |
| 6 | `feat/oauth-client-credentials-*` | domínio → aplicação (porta `Signer`) → integração | `/token` com `client_credentials`; o primeiro token emitido de ponta a ponta |
| 7 | `feat/oauth-authorization-code-*` | domínio → aplicação → integração | `/authorize`, login, sessão, consentimento, código + PKCE |
| 8 | `feat/oauth-refresh-*` | domínio → aplicação → integração | refresh com rotação e detecção de reuso, `/revoke`, `/introspect` |
| 9 | `feat/oidc-*` | domínio → aplicação → integração | `id_token`, `/userinfo`, scopes `openid`/`profile`/`email` |
| 10 | `feat/admin-auth-*` | aplicação → integração | API admin protegida pelos próprios tokens (tenant de sistema) |

Depois da stack 10, a suíte de conformidade da OpenID Foundation (Basic OP) roda como verificação manual.

## Decisões tomadas

- **API admin sem autenticação até a stack 10** (decidido na stack 1, substituído na stack 10 pela [ADR 0011](adr/0011-api-admin-com-tokens-do-tenant-de-sistema.md)): as rotas `/admin/...` ficavam abertas e só podiam ser expostas em rede interna.
- **Segredo de client como SHA-256, com rotação em período de graça** (decidido antes da stack 3): veja a [ADR 0008](adr/0008-segredo-de-client.md).
- **Scopes dos clients na stack 4** (decidido antes da stack 3): os scopes permitidos e o conjunto padrão de cada client apontam para permissões de APIs, e entram junto com elas, quando dá para validar que existem.
- **Redirect URI de loopback aceita qualquer porta** (anotado antes da stack 3, vale para a stack 7): o RFC 8252 exige isso para apps nativos, uma exceção à comparação exata da ADR 0007.
- **Erros identificados por códigos** (decidido antes da stack 4): a API retorna só o código de erro, um por regra de negócio, definido onde o erro nasce. Veja a [ADR 0009](adr/0009-codigos-de-erro.md).
- **Rotação de chaves calculada pelos instantes** (decidido na stack 5): a tabela `signing_keys` só recebe inserções. A situação de cada chave (pendente, ativa, substituída, expirada) decorre do `activates_at` dela e do da chave seguinte, então nada precisa de worker. Uma chave nova espera `SIGNING_KEY_ACTIVATION_DELAY` (padrão 24h, sempre acima do cache de 5 minutos do JWKS) antes de assinar, e a substituída fica publicada por `SIGNING_KEY_RETENTION` (padrão 1h, nunca menos que a vida de um token). Duas rotações concorrentes viram uma só pela unicidade de `(tenant_id, replaces)`.
- **Primeira chave criada pela administração** (decidido na stack 5): um tenant só ganha chave com `POST /admin/tenants/{id}/keys`, e a primeira já assina. Até lá, o JWKS dele fica vazio, e a emissão de tokens da stack 6 precisa responder com um código de erro.
- **Issuer vindo da configuração** (decidido na stack 5): a base do issuer é `ISSUER_BASE_URL`, nunca o cabeçalho `Host` da requisição, que assim não decide o `iss`.
- **Porta `Signer` na stack 6** (decidido na stack 5): a porta nasce com o `/token`, o primeiro caso de uso que assina. A stack 5 já deixa o `aesgcm.Sealer.Open` pronto para ela, e a stack 6 o usa como a porta `KeyOpener`.
- **Modelo de access** (decidido na stack 4, detalha a ADR 0006):
  - o identificador da API é o `audience`, uma URL https única no tenant;
  - na v1 uma permissão não sai da API, nem uma API ou um papel são apagados, para que nada aponte para algo que sumiu;
  - um papel guarda pares de API e permissão, porque duas APIs podem declarar o mesmo nome;
  - ao atribuir um papel, `access` confere o usuário ou client chamando a aplicação de `identity` e de `client`;
  - os scopes de um client também são pares de API e permissão, e o conjunto padrão fica dentro dos permitidos. O `PUT` de um client substitui os scopes: o que fica de fora sai.

- **Audience pelo `resource`** (decidido na stack 6): o client diz a API do token pelo parâmetro `resource` do RFC 8707, obrigatório e com um só valor, porque o nome de uma permissão se repete entre APIs. Sem ele, ou com uma URI que não é API do tenant, o `/token` responde `invalid_target`.
- **Token sem permissão é recusado** (decidido na stack 6): se os papéis do client não dão nada do que foi pedido, ou do padrão quando o `scope` falta, o `/token` responde `invalid_scope`, como o RFC 6749 permite. Quando sobra alguma, o token sai só com ela, e o `scope` da resposta mostra o que ficou.
- **Scope pedido que não é permissão fica de fora** (decidido na stack 6): um token como `openid` não é permissão de nenhuma API, e o `access` o ignora em vez de recusar, para que a stack 9 trate os scopes do OIDC à parte.
- **Tenant sem chave responde 503** (decidido na stack 6): `signing_key_not_found`, porque o client não tem como corrigir; quem resolve é a administração do tenant.

- **Login e consentimento num frontend externo** (decidido antes da stack 7): as páginas ficam numa SPA de outro projeto, que usa uma API JSON sem cookie. O cookie de sessão só é gravado numa navegação de volta ao authenticator. Veja a [ADR 0010](adr/0010-login-e-consentimento-em-frontend-externo.md).

- **`resource` obrigatório também no `/authorize`** (decidido na stack 7): como no `/token`, o client diz a API do token. As permissões são calculadas depois do login, e o consentimento mostra só as efetivas.
- **Sessão e pedido em cookies presos ao issuer** (decidido na stack 7): `Path=/t/<slug>`, `HttpOnly`, `Secure`, `SameSite=Lax`. A sessão vive 12 horas e não tem logout até a stack 9.
- **Limpeza sem worker** (decidido na stack 7): pedidos, sessões e códigos vencidos são apagados a cada linha nova do mesmo tenant.
- **Um hasher de senhas por processo** (decidido na stack 7): o cadastro de usuários e o login do frontend dividem o mesmo argon2 e o mesmo limite de hashes simultâneos.

- **Refresh só para o usuário** (decidido na stack 8): o refresh token sai na troca do código, e só para o client que tem o grant `refresh_token`. O `client_credentials` não recebe refresh (RFC 6749, seção 4.4.3), porque o client já pode pedir outro token com as credenciais.
- **Família de refresh com vida absoluta** (decidido na stack 8): a troca do código abre uma família que vive 30 dias, e a rotação não estende esse prazo. Depois dele, o client volta ao `/authorize`, onde a sessão de 12 horas pode evitar a senha.
- **Rotação sem período de graça** (decidido na stack 8): cada uso troca o refresh por um novo, e o antigo fica gravado como usado. Apresentar um refresh já usado, inclusive em duas trocas concorrentes do mesmo, revoga a família inteira e responde `invalid_grant`.
- **Permissões recalculadas no refresh** (decidido na stack 8): o access token novo leva só as permissões da família que o usuário ainda tem, porque uma mudança de papel vale no próximo token (ADR 0006). O `scope` do pedido só pode reduzir as da família, e o `resource`, se vier, precisa ser o da família. Se não sobra nenhuma permissão, a resposta é `invalid_scope` e o refresh não é gasto.
- **`/revoke` só para refresh tokens** (decidido na stack 8): o client revoga a família de um refresh dele; um public se identifica só pelo `client_id`. Um token desconhecido, de outro client ou malformado responde 200 sem fazer nada (RFC 7009, seção 2.2). O access token é um JWT de 10 minutos sem estado, e revogá-lo responde `unsupported_token_type`.
- **`/introspect` só para clients confidential** (decidido na stack 8): um refresh token só aparece ativo para o client dono dele. Um access token aparece ativo para qualquer client confidential do tenant se a assinatura, o `iss` e o `exp` conferem; revogar a família não o desativa antes do `exp`.

- **`openid` dispensa o `resource`** (decidido na stack 9): um `/authorize` com `openid` pode vir sem `resource`, como mandam os clients de OIDC e a suíte de conformidade. Nesse caso, o access token é do próprio issuer (`aud` é o issuer), leva só os scopes do OIDC e serve só ao `/userinfo`. Com `resource`, o token da API leva as permissões e também os scopes do OIDC.
- **Scopes do OIDC fora do access** (decidido na stack 9): `openid`, `profile` e `email` não são permissões de nenhuma API. O `oauth` os tira do pedido e os soma às permissões efetivas; `profile` e `email` sem `openid` são ignorados. O consentimento os mostra junto das permissões e os lembra do mesmo jeito.
- **`id_token` mínimo** (decidido na stack 9): `iss`, `sub`, `aud` (o client), `exp`, `iat`, `auth_time` e `nonce`, com vida de 10 minutos e `typ: JWT`. Os claims de perfil saem só no `/userinfo`. Ele sai na troca do código com `openid` e em cada refresh de uma família com `openid`, este sem `nonce` (OIDC Core, seção 12.2).
- **`/userinfo` com qualquer access token do issuer** (decidido na stack 9): GET ou POST, com o token no `Authorization: Bearer`. Vale qualquer access token ativo do issuer com `openid`, seja qual for o `aud`. O `profile` dá `name` e `updated_at`; o `email` dá `email` e `email_verified: false`, porque ainda não há verificação de e-mail.

- **Primeiro administrador pelo `cmd/admin`** (decidido antes da stack 10): um comando que roda uma vez cria o tenant de sistema, o primeiro usuário e um client de automação com a permissão `admin:manage`. Veja a [ADR 0011](adr/0011-api-admin-com-tokens-do-tenant-de-sistema.md).

## Pontos em aberto

Decidir antes da stack indicada:

- **Parâmetros de OIDC antes da conformidade** (depois da stack 9): `prompt`, `max_age` e `login_hint` ficaram de fora da stack 9 e são cobrados pela suíte Basic OP.
- **Fluxos de conta** (depois da stack 9): verificação de e-mail, recuperação de senha e MFA exigem envio de e-mail, um contexto novo.
