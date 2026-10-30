# ADR 0003: goose para as migrações do banco

- **Status:** aceita
- **Data:** 2026-10-24

## Contexto

O schema do Postgres (veja a [ADR 0002](0002-driver-postgres.md)) precisa evoluir junto com o código. As mudanças ficam versionadas no repositório e são aplicadas por um comando próprio, local e em deploy.

Requisitos obrigatórios:

1. migrações em SQL puro, sem DSL nem ORM;
2. versionamento no repositório, com a ordem de aplicação explícita no nome do arquivo;
3. um comando específico para aplicar, desfazer e ver o estado.

Critérios de desempate:

- cada migração roda numa transação, e uma falha não deixa o banco num estado intermediário;
- trava contra duas réplicas migrando ao mesmo tempo;
- uso como biblioteca, para que as migrações rodem como um entrypoint do projeto e com o mesmo driver (pgx), sem uma CLI externa para instalar;
- projeto mantido.

## Opções avaliadas

Versões vigentes em outubro de 2026.

| | goose v3.29 | golang-migrate v4.20 | tern v2.4 | dbmate v2.37 |
|---|---|---|---|---|
| Formato | um arquivo, com `-- +goose Up` e `-- +goose Down` | dois arquivos, `.up.sql` e `.down.sql` | um arquivo, separado por `---- create above / drop below ----` | um arquivo, com `-- migrate:up` e `-- migrate:down` |
| Transação por migração | sim, com `NO TRANSACTION` opcional | depende do driver; o arquivo inteiro vai num só comando | sim | sim |
| Falha no meio | rollback, o banco continua na versão anterior | marca o banco como `dirty` e exige `force` manual | rollback | rollback |
| Trava entre réplicas | advisory lock de sessão (`lock.NewPostgresSessionLocker`) | advisory lock | advisory lock | não |
| Biblioteca com `fs.FS` (`go:embed`) | sim (`goose.NewProvider`) | sim (`source/iofs`) | sim | parcial; feito para ser CLI |
| Driver | qualquer `*sql.DB`, inclusive pgx via `stdlib.OpenDBFromPool` | driver próprio por banco (`database/pgx/v5`) | pgx nativo | drivers próprios |
| Comunidade | ~11,6k stars, release em out/2026 | ~19k stars, release em set/2026 | ~1,3k stars | ~7,5k stars |

Leitura de cada opção:

- **goose:** atende os três requisitos e os critérios de desempate. A API `Provider` não usa estado global, recebe as migrações por `fs.FS` e devolve o resultado de cada passo.
- **golang-migrate:** o mais popular. Os dois arquivos por migração e o estado `dirty`, que trava o banco depois de uma falha até alguém rodar `force`, pesam contra.
- **tern:** do mesmo autor do pgx e bem integrado a ele, mas com comunidade pequena e templates Go no SQL que não procuramos.
- **dbmate:** simples e agnóstico de linguagem, mas pensado como CLI. Não tem trava entre réplicas.

## Decisão

Usar **`github.com/pressly/goose/v3`** como biblioteca, por trás de `internal/platform/postgres/migrate`, num entrypoint próprio, `cmd/migrate`.

- As migrações ficam em `migrations/`, embutidas no binário com `go:embed`. As convenções estão em [`migrations/README.md`](../../migrations/README.md).
- A numeração é **sequencial** (`00001_cria_pedidos.sql`), não por timestamp. Duas branches que criam a mesma versão quebram o `make check`, porque o goose recusa versões duplicadas. Assim, a ordem no banco é sempre a ordem da `main`, nunca fora de ordem.
- O arquivo novo nasce de `migrate.Create`, implementação própria, porque o `goose.Create` depende de configuração global.
- Comandos: `make migrate`, `make migrate-down`, `make migrate-status` e `make migrate-new NAME=...`.

## Consequências

- O `cmd/migrate` segue as regras de entrypoint do `AGENTS.md`. No SIGINT ou SIGTERM, a migração em andamento tem `MIGRATE_SHUTDOWN_TIMEOUT` para terminar, e as seguintes não começam. Se o prazo estourar, a migração é cancelada, a transação faz rollback e o processo sai com erro.
- O `*sql.DB` que o goose exige sai do mesmo `pgxpool` da ADR 0002, e fechar esse `*sql.DB` não fecha o pool.
- `TestEmbeddedMigrationsRoundTrip` aplica, desfaz e reaplica todas as migrações no `make check`, e garante que cada Down desfaz o seu Up.
- O goose fica confinado a `internal/platform/postgres`, com verificação no teste em `internal/architecture`.
- O `go.mod` do goose lista drivers de outros bancos (MySQL, ClickHouse, SQLite...). Eles entram no grafo de módulos e no `go.sum`, mas não no binário, porque só os pacotes importados são compilados. O `govulncheck` analisa apenas o código alcançável.
