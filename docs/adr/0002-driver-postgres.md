# ADR 0002: pgx como driver do Postgres

- **Status:** aceita
- **Data:** 2026-10-24

## Contexto

A aplicação passa a ter um banco Postgres: a 18.6, a versão estável mais recente, já que a 19 ainda está em release candidate. Falta escolher o driver que os adaptadores em `internal/<contexto>/infrastructure/postgres` vão usar para falar com ele. A escolha precisa respeitar as camadas descritas na seção Arquitetura do [`AGENTS.md`](../../AGENTS.md): domínio e aplicação nunca enxergam o driver.

Requisitos obrigatórios:

1. projeto mantido, com suporte às versões atuais do Postgres;
2. pool de conexões com prazos e verificação de saúde;
3. erros que exponham o SQLSTATE, para os adaptadores traduzirem violações (chave duplicada, FK) nos erros que as portas prometem.

Critérios de desempate:

- suporte aos tipos do Postgres (`jsonb`, arrays, `uuid`, `numeric`, ranges) sem conversão manual;
- recursos próprios do Postgres: `COPY`, `LISTEN/NOTIFY`, batch de queries;
- poucas dependências transitivas, o que diminui a superfície do `govulncheck`;
- compatibilidade com as ferramentas de migração e geração de código mais usadas (goose, golang-migrate, sqlc).

## Opções avaliadas

Versões vigentes em outubro de 2026.

| | pgx v5.11, API nativa (`pgxpool`) | pgx v5.11 via `database/sql` (`pgx/v5/stdlib`) | lib/pq v1.12 |
|---|---|---|---|
| Manutenção | muito ativa | a mesma do pgx | ativa, em ritmo menor |
| Protocolo | binário, com cache de prepared statements | binário, atrás da camada do `database/sql` | texto |
| Pool | `pgxpool`: health check, tempo de vida e hooks por conexão | pool genérico do `database/sql` | pool genérico do `database/sql` |
| Tipos do Postgres | nativos | parciais, via `Scan` genérico | limitados |
| `COPY`, `LISTEN/NOTIFY`, batch | sim | só tirando a conexão crua de dentro do `database/sql` | `COPY` e `LISTEN`, sem batch |
| Erros com SQLSTATE | `*pgconn.PgError` | `*pgconn.PgError` | `*pq.Error` |
| Dependências externas | poucas (puddle, x/sync, x/text) | as mesmas | nenhuma |
| Trocar de banco depois | presa ao Postgres | basta trocar o driver | basta trocar o driver |

Leitura de cada opção:

- **pgx nativo:** atende os três requisitos e todos os critérios de desempate. Como contrapartida, os adaptadores ficam presos à API do pgx.
- **pgx via `database/sql`:** atende os requisitos, mas perde justamente o que diferencia o pgx (tipos, batch, pool próprio) em troca de uma portabilidade de banco que o projeto não procura.
- **lib/pq:** atende os requisitos, sem dependências. O protocolo é de texto, o suporte a tipos é menor, e o desenvolvimento ativo do ecossistema está no pgx.

## Decisão

Usar **`github.com/jackc/pgx/v5`**, pela API nativa e com o pool `pgxpool`.

Exemplo de uso num adaptador:

```go
// internal/pedido/infrastructure/postgres/repositorio.go
func (r *Repositorio) Buscar(ctx context.Context, id string) (application.Pedido, error) {
	var p application.Pedido
	err := r.pool.QueryRow(ctx, "select id, total from pedidos where id = $1", id).Scan(&p.ID, &p.Total)
	if errors.Is(err, pgx.ErrNoRows) {
		return application.Pedido{}, application.ErrPedidoNaoEncontrado
	}
	...
}
```

## Consequências

- `internal/platform/postgres.Open` cria o pool a partir de `DATABASE_URL` e confirma, dentro de um prazo, que o banco responde. Assim o processo falha ao subir, não na primeira requisição. Os ajustes do pool (`pool_max_conns`, ...) vão como parâmetros na própria URL.
- O pgx fica confinado a `internal/*/infrastructure/postgres` e `internal/platform/postgres`, com verificação no teste em `internal/architecture`. Os entrypoints recebem o `*pgxpool.Pool` de `Open` e o repassam aos adaptadores sem importar o pgx.
- Os testes de integração usam `internal/platform/postgres/postgrestest`, que cria um banco descartável por teste no Postgres do compose. Por isso o `make check` sobe o banco e roda esses testes junto com os demais.
- O módulo ganha as dependências indiretas do pgx: `pgpassfile`, `pgservicefile`, `puddle`, `x/sync` e `x/text`.
