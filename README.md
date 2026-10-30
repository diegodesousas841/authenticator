# go-scaffold-ai-ready

Template para começar projetos Go prontos para desenvolvimento com agentes de IA (Claude Code, Codex, Cursor) e com pessoas, seguindo as mesmas regras.

## O que vem pronto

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

## Começando um projeto novo

```sh
gh repo create <org>/<projeto> --template diegodesousas841/go-scaffold-ai-ready --private --clone
cd <projeto>
make repo-setup                      # merge só por squash, apaga branch no merge
git switch -c chore/bootstrap
make rename MODULE=github.com/<org>/<projeto>
make image
make check
git commit -am "chore: adapta o template ao projeto"
git push -u origin chore/bootstrap && gh pr create --base main --fill
```

O `make rename` troca o caminho do módulo em todos os arquivos (`go.mod`, `tools/`, `.golangci.yml`, imports) e o nome do projeto nos `main.go` de `cmd/` e no título do README.

## Dia a dia

```sh
make help     # todos os comandos
make up       # opcional: deixa o container e o banco de pé (comandos mais rápidos)
make test
make check    # antes de commit/PR
make migrate  # aplica as migrações de migrations/ no banco local
```

Todo comando do `make` sobe também o Postgres do compose e espera ele ficar pronto. Dentro do container, `DATABASE_URL` aponta para ele. Os dados ficam no volume `pgdata`, que só o `make clean` apaga.

As regras de trabalho (branches, tamanho de PR, stacks, arquitetura, ferramentas e travas) estão no [`AGENTS.md`](AGENTS.md). Ele é a fonte da verdade para pessoas e agentes.

## Estrutura

```
.claude/            settings e hooks do Claude Code (travas e formatação)
.devcontainer/      Dockerfile do ambiente
.github/            CI, Dependabot e template de PR
cmd/api/            entrypoint do servidor HTTP (placeholder); cada entrypoint tem seu cmd/<nome>
cmd/migrate/        entrypoint das migrações do banco (up, down, status, create)
docs/adr/           decisões de arquitetura (ADRs)
internal/           código da aplicação: <contexto>/{domain,application,infrastructure} e platform/
migrations/         migrações SQL versionadas (convenções no README da pasta)
tools/              versões fixadas das ferramentas (golangci-lint, govulncheck, dlv; gopls em tools/gopls)
AGENTS.md           regras para pessoas e agentes
Makefile            todos os comandos
compose.yaml        serviços `dev` (ambiente Go) e `postgres` (banco, porta 5432)
```

A pasta `internal/` ainda não existe no template. As camadas, as regras de dependência e as metodologias obrigatórias (TDD, Clean Code e SOLID) estão na seção [Arquitetura](AGENTS.md#arquitetura) do `AGENTS.md`.

## Limitações conhecidas

- **Proteção da `main`:** num repositório privado no plano gratuito, o GitHub não permite proteger a `main` nem exigir CI verde. As travas do Claude Code cobrem os agentes. Para pessoas, torne o repo público ou use GitHub Pro.
- **Ferramentas de `tools/`:** o Dependabot não as atualiza ([dependabot-core#12050](https://github.com/dependabot/dependabot-core/issues/12050)). Use `make tools-update`.
- **`gh stack`:** ainda está em preview. Se não estiver habilitado no repo, o `AGENTS.md` descreve o fluxo sequencial alternativo.
