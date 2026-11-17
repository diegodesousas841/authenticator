# ADR 0011: API admin protegida pelos tokens do tenant de sistema

- **Status:** aceita
- **Data:** 2026-11-17

## Contexto

Até a stack 10, as rotas `/admin/...` ficam abertas e só podem ser expostas em rede interna (veja o [roadmap](../roadmap.md)). Elas criam tenants, usuários, clients, papéis e chaves de assinatura: quem as alcança controla todos os tenants.

O authenticator já emite e valida os próprios tokens. Em vez de um segundo mecanismo de credencial, a administração pode ser um tenant como os outros, cujos tokens abrem a API admin. Falta decidir:

1. o que um token precisa ter para abrir a API admin;
2. como nasce o primeiro administrador, já que, sem ele, ninguém consegue o primeiro token.

## Decisão

### O tenant de sistema

O tenant de slug `ADMIN_TENANT_SLUG` (padrão `system`) é o tenant de sistema. Ele é um tenant comum, com os mesmos usuários, clients, papéis e chaves. Nele existe uma API de audience `ADMIN_AUDIENCE` (padrão `https://authenticator/admin`), com a permissão `admin:manage`.

### O que abre a API admin

Toda rota abaixo de `/admin` exige `Authorization: Bearer` com um access token que:

- foi assinado por uma chave publicada no JWKS do tenant de sistema;
- tem o `iss` do tenant de sistema e ainda não venceu;
- tem `aud` igual a `ADMIN_AUDIENCE` e `admin:manage` no `scope`.

O sujeito pode ser um usuário, pelo `authorization_code`, ou um client, pelo `client_credentials`. Quem dá a permissão é o RBAC do próprio tenant de sistema (ADR 0006).

Sem token, ou com um token que não confere, a resposta é 401 `invalid_token`. Com um token válido sem a permissão, é 403 `insufficient_scope`. As duas trazem o desafio `WWW-Authenticate: Bearer` do RFC 6750.

Na v1, a permissão é uma só e dá acesso total: não há administrador de um tenant só.

### O primeiro administrador

Um comando novo, `cmd/admin bootstrap`, roda uma única vez, depois do `cmd/migrate`. Ele cria, pelos casos de uso de cada contexto:

1. o tenant de sistema;
2. o primeiro usuário, com o e-mail e o nome dos flags e a senha da variável `ADMIN_PASSWORD`;
3. a primeira chave de assinatura do tenant;
4. a API admin com a permissão `admin:manage`;
5. o papel `Administradores`, com essa permissão;
6. o client confidential `Automação`, com `client_credentials` e a API admin nos scopes padrão;
7. as atribuições do papel ao usuário e ao client.

O comando imprime o `client_id` e o segredo do client uma única vez. Com eles, a operação obtém o primeiro token e cria o resto pela API admin, inclusive o client de um console para o usuário entrar pelo navegador.

O comando recusa rodar se o slug já é de um tenant. Ele cria o usuário logo depois do tenant, para que um e-mail ou uma senha inválidos falhem antes do resto. Se ele falhar no meio, o tenant fica pela metade, e a saída é rodar de novo com outro `ADMIN_TENANT_SLUG`.

### Onde o código fica

- **O contexto `system`:** a sequência do bootstrap chama cinco contextos e é regra de negócio, então não fica no `main.go`. Ele tem a aplicação, com o caso de uso `BootstrapSystem` e as portas para os outros contextos; a infraestrutura, com um adaptador por contexto; e o `bootstrap/admin`.
- **O `bootstrap/admin` de cada contexto:** cada contexto que o comando usa ganha um, que entrega os casos de uso ao `cmd/admin` sem as rotas HTTP.
- **A conferência do token:** fica em `oauth`, no caso de uso `AuthorizeAdmin`, e o middleware HTTP fica em `oauth/infrastructure/http`. O `cmd/api` aplica o middleware a todo módulo montado abaixo de `/admin`.

## Consequências

- A API admin pode sair da rede interna. A segurança dela passa a ser a das chaves e do RBAC do tenant de sistema.
- O tenant de sistema aparece na listagem de tenants e pode ser alterado pela própria API admin. Desativá-lo ou tirar a permissão do último administrador tranca a administração, e a saída é um novo bootstrap com outro slug.
- `ADMIN_TENANT_SLUG` e `ADMIN_AUDIENCE` precisam ser os mesmos no `cmd/api` e no `cmd/admin`.
- Os testes de ponta a ponta do `cmd/api` passam a fazer o bootstrap e a usar um token do client `Automação` em cada chamada à administração.
