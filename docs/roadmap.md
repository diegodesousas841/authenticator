# Roadmap do authenticator

Plano de construção do servidor OAuth 2.1/OIDC multitenant. As decisões estão nos ADRs:

- [0005: multitenancy com RLS](adr/0005-multitenancy-rls.md);
- [0006: permissões em RBAC](adr/0006-modelo-de-permissoes-rbac.md);
- [0007: perfil OAuth](adr/0007-perfil-oauth.md);
- [0008: segredo de client](adr/0008-segredo-de-client.md).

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
| 5 | `feat/oauth-keys-*` | domínio → aplicação (portas `Signer`, `KeySource`) → infra (`jose`) → integração | chave por tenant, cifrada; rotação; `/jwks.json` e discovery |
| 6 | `feat/oauth-client-credentials-*` | domínio → aplicação → integração | `/token` com `client_credentials`; o primeiro token emitido de ponta a ponta |
| 7 | `feat/oauth-authorization-code-*` | domínio → aplicação → integração | `/authorize`, login, sessão, consentimento, código + PKCE |
| 8 | `feat/oauth-refresh-*` | domínio → aplicação → integração | refresh com rotação e detecção de reuso, `/revoke`, `/introspect` |
| 9 | `feat/oidc-*` | domínio → aplicação → integração | `id_token`, `/userinfo`, scopes `openid`/`profile`/`email` |
| 10 | `feat/admin-auth-*` | aplicação → integração | API admin protegida pelos próprios tokens (tenant de sistema) |

Depois da stack 10, a suíte de conformidade da OpenID Foundation (Basic OP) roda como verificação manual.

## Decisões tomadas

- **API admin sem autenticação até a stack 10** (decidido na stack 1): as rotas `/admin/...` ficam abertas e só podem ser expostas em rede interna, até passarem a exigir os tokens do próprio authenticator.
- **Segredo de client como SHA-256, com rotação em período de graça** (decidido antes da stack 3): veja a [ADR 0008](adr/0008-segredo-de-client.md).
- **Scopes dos clients na stack 4** (decidido antes da stack 3): os scopes permitidos e o conjunto padrão de cada client apontam para permissões de APIs, e entram junto com elas, quando dá para validar que existem.
- **Redirect URI de loopback aceita qualquer porta** (anotado antes da stack 3, vale para a stack 7): o RFC 8252 exige isso para apps nativos, uma exceção à comparação exata da ADR 0007.

## Pontos em aberto

Decidir antes da stack indicada:

- **Formato dos erros da API** (stack 4): hoje as respostas trazem `error` (código em slug) e `message` (texto em português). Decidido: a API retorna apenas o código de erro, em slug `snake_case` e sem números, como os códigos do OAuth (`invalid_grant`), e o texto em português deixa de ser retornado. A discutir: como a mudança chega a `tenant`, `identity` e `client`.
- **Bootstrap do tenant de sistema** (stack 10, adiado da stack 1): como nasce o primeiro administrador? Uma sugestão é um comando `cmd/admin` que cria o tenant de sistema e um usuário, uma única vez.
- **Páginas de login e consentimento** (stack 7): HTML mínimo com `html/template` servido pelo `cmd/api`, ou um frontend separado?
- **Fluxos de conta** (depois da stack 9): verificação de e-mail, recuperação de senha e MFA exigem envio de e-mail, um contexto novo.
