# authenticator

Servidor OAuth 2.1 / OpenID Connect multitenant, para autenticar e autorizar usuários e aplicações, com permissões por papéis (RBAC) em cada tenant.

**Estado:** em construção. As decisões de design e o roadmap ficam em `docs/`.

O projeto nasceu do template [go-scaffold-ai-ready](https://github.com/diegodesousas841/go-scaffold-ai-ready) e segue as mesmas regras para pessoas e agentes de IA.

## Ambiente de desenvolvimento

- **Ambiente containerizado** com Go 1.27.3. Nada de Go no host: todo comando roda no container via `make`.
- **Portão de qualidade único:** `make check` roda formatação, `go vet`, golangci-lint, testes com `-race` e govulncheck. É o mesmo comando no host, no container e no CI.
- **Regras para agentes** em [`AGENTS.md`](AGENTS.md): fluxo de branches, PRs pequenos, stacks, arquitetura em camadas e critério de pronto. O `CLAUDE.md` importa o mesmo arquivo.
- **Travas no Claude Code:**
  - bloqueia commit e push na `main`;
  - nega `go` no host;
  - formata cada `.go` editado.
- **CI no GitHub Actions** com cache da imagem. **Dependabot** para módulos Go, imagem Docker e Actions.

## Pré-requisitos no host

| Ferramenta | Para quê |
|---|---|
| Docker com Compose v2 (Docker Desktop ou Engine) | Ambiente de desenvolvimento |
| `make` | Comandos do projeto |
| `git` e [`gh`](https://cli.github.com/) | Branches, PRs |
| [`gh stack`](https://docs.github.com/en/pull-requests/how-tos/stacked-pull-requests) (`gh extension install github/gh-stack`) | Tarefas grandes em stacks de PRs |
| `jq` | Hooks do Claude Code |

Go **não** precisa estar instalado no host.

## Começando

```sh
gh repo clone diegodesousas841/authenticator
cd authenticator
make image
make check
```

Se as portas 5432 ou 8080 do host já estiverem em uso (outro projeto do mesmo template, por exemplo), defina `POSTGRES_PORT` e `HTTP_PORT` antes dos comandos, por exemplo `POSTGRES_PORT=55433 HTTP_PORT=8081 make check`.

## Dia a dia

```sh
make help     # todos os comandos
make up       # opcional: deixa o container e o banco de pé (comandos mais rápidos)
make test
make check    # antes de commit/PR
make migrate  # aplica as migrações de migrations/ no banco local
```

Todo comando do `make` sobe também o Postgres do compose e espera ele ficar pronto. Os dados ficam no volume `pgdata`, que só o `make clean` apaga.

Dentro do container, duas URLs apontam para o banco, cada uma com um papel (veja o [ADR 0005](docs/adr/0005-multitenancy-rls.md)):

| Variável | Papel | Quem usa |
|---|---|---|
| `DATABASE_URL` | `authenticator_app`, sem `SUPERUSER` nem `BYPASSRLS`: o Row-Level Security vale | `cmd/api` e os testes que conectam como a aplicação (`postgrestest.AppURL`) |
| `MIGRATE_DATABASE_URL` | `app`, dono das tabelas | `cmd/migrate` e a criação dos bancos de teste (`postgrestest.URL`) |

O `cmd/api` também exige quatro variáveis do contexto oauth (veja as ADRs [0007](docs/adr/0007-perfil-oauth.md) e [0010](docs/adr/0010-login-e-consentimento-em-frontend-externo.md)). O `compose.yaml` traz valores que só servem para desenvolvimento:

| Variável | O que é |
|---|---|
| `ISSUER_BASE_URL` | URL pública do authenticator. O issuer de cada tenant é `<base>/t/<slug>`. Precisa ser https, ou http no loopback |
| `KEY_ENCRYPTION_KEY` | chave mestra que cifra as chaves de assinatura, 32 bytes em base64. Perdê-la invalida todas as chaves |
| `LOGIN_UI_URL` | página de login do frontend externo, que recebe `login_challenge` e `tenant` na query. Precisa ser https, ou http no loopback |
| `CONSENT_UI_URL` | página de consentimento do frontend externo, que recebe `consent_challenge` e `tenant`. As origens das duas são as únicas que o CORS libera |

Os prazos da rotação de chaves, `SIGNING_KEY_ACTIVATION_DELAY` e `SIGNING_KEY_RETENTION`, são opcionais. O [roadmap](docs/roadmap.md#decisões-tomadas) explica os dois.

### Primeiro administrador

Toda rota `/admin/...` exige `Authorization: Bearer` com um access token do tenant de sistema para a API admin, com a permissão `admin:manage` (veja a [ADR 0011](docs/adr/0011-api-admin-com-tokens-do-tenant-de-sistema.md)). Num banco novo, depois do `make migrate`, crie o tenant de sistema e o primeiro administrador uma única vez:

```sh
ADMIN_PASSWORD='uma-senha-longa-de-verdade' make run CMD=admin ARGS="bootstrap -email root@acme.com -name Root"
```

O comando imprime o `client_id` e o `client_secret` do client `Automação`, que só aparecem ali. Com eles, peça o primeiro token:

```sh
curl -u "$CLIENT_ID:$CLIENT_SECRET" -d grant_type=client_credentials \
  -d resource=https://authenticator/admin http://localhost:8080/t/system/token
```

O `cmd/admin` usa o `DATABASE_URL`, a `KEY_ENCRYPTION_KEY` e as variáveis do argon2 do `cmd/api`. `ADMIN_TENANT_SLUG` (padrão `system`) e `ADMIN_AUDIENCE` (padrão `https://authenticator/admin`) são opcionais, mas precisam ser os mesmos nos dois.

O papel `authenticator_app` nasce do `.devcontainer/postgres/app-role.sql`, que o Postgres só roda quando o volume é criado. Num volume anterior a ele, rode `make clean` uma vez. Fora do compose, a infraestrutura cria o papel antes da primeira migração.

As regras de trabalho (branches, tamanho de PR, stacks, arquitetura, ferramentas e travas) estão no [`AGENTS.md`](AGENTS.md). Ele é a fonte da verdade para pessoas e agentes.

## Estrutura

```
.claude/            settings e hooks do Claude Code (travas e formatação)
.devcontainer/      Dockerfile do ambiente
.github/            CI, Dependabot e template de PR
cmd/api/            entrypoint do servidor HTTP (placeholder); cada entrypoint tem seu cmd/<nome>
cmd/admin/          entrypoint da administração do processo (bootstrap do tenant de sistema)
cmd/migrate/        entrypoint das migrações do banco (up, down, status, create)
docs/adr/           decisões de arquitetura (ADRs)
docs/openapi.yaml   especificação OpenAPI 3.0 do cmd/api (também importa no Insomnia)
internal/           código da aplicação: <contexto>/{domain,application,infrastructure} e platform/
migrations/         migrações SQL versionadas (convenções no README da pasta)
tools/              versões fixadas das ferramentas (golangci-lint, govulncheck, dlv; gopls em tools/gopls)
AGENTS.md           regras para pessoas e agentes
insomnia.yaml       coleção do Insomnia com as chamadas do cmd/api (por enquanto, o health check)
Makefile            todos os comandos
compose.yaml        serviços `dev` (ambiente Go) e `postgres` (banco, porta 5432)
```

As camadas, as regras de dependência e as metodologias obrigatórias (TDD, Clean Code e SOLID) estão na seção [Arquitetura](AGENTS.md#arquitetura) do `AGENTS.md`.

## Limitações conhecidas

- **Proteção da `main`:** num repositório privado no plano gratuito, o GitHub não permite proteger a `main` nem exigir CI verde. As travas do Claude Code cobrem os agentes. Para pessoas, torne o repo público ou use GitHub Pro.
- **Ferramentas de `tools/`:** o Dependabot não as atualiza ([dependabot-core#12050](https://github.com/dependabot/dependabot-core/issues/12050)). Use `make tools-update`.
- **`gh stack`:** ainda está em preview. Se não estiver habilitado no repo, o `AGENTS.md` descreve o fluxo sequencial alternativo.
