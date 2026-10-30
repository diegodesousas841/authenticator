# Migrações

Migrações do banco em SQL puro, aplicadas pelo `cmd/migrate` com o [goose](https://github.com/pressly/goose). A [ADR 0003](../docs/adr/0003-migracoes.md) registra a escolha.

## Comandos

```sh
make migrate-new NAME=create_orders  # cria migrations/NNNNN_create_orders.sql
make migrate                         # aplica as pendentes
make migrate-status                  # lista aplicadas e pendentes
make migrate-down                    # desfaz a última aplicada
```

## Convenções

- **Nome:** `NNNNN_descricao.sql`, sequencial, em snake_case minúsculo. Use sempre o `make migrate-new`, que calcula o próximo número.
- **Seções:** todo arquivo tem `-- +goose Up` e `-- +goose Down`. O Down desfaz exatamente o Up. O teste `TestEmbeddedMigrationsRoundTrip` (em `cmd/migrate`) aplica, desfaz e reaplica tudo no `make check`.
- **Transação:** cada migração roda numa transação, e um erro desfaz a migração inteira. Comandos que não rodam em transação, como `CREATE INDEX CONCURRENTLY`, pedem `-- +goose NO TRANSACTION` no topo do arquivo, numa migração só para eles.
- **Blocos com `;` internos** (funções, `DO $$ ... $$`): envolva o bloco com `-- +goose StatementBegin` e `-- +goose StatementEnd`.
- **Tabelas de tenant:** toda tabela com dados de um tenant nasce, na mesma migração, com `tenant_id uuid NOT NULL` nas chaves e com a política do [ADR 0005](../docs/adr/0005-multitenancy-rls.md): `ENABLE` e `FORCE ROW LEVEL SECURITY` e a política `tenant_isolation` lendo `app.tenant_id` num subselect, `(SELECT nullif(current_setting('app.tenant_id', true), '')::uuid)`, para que ela seja calculada uma vez por query. Os índices começam por `tenant_id`. Os adaptadores acessam essas tabelas só dentro de `postgres.InTenant`, que define o tenant da transação, e não fazem nada lento dentro dela (hash de senha, assinatura, chamada externa): a conexão fica presa enquanto a transação dura.
- **Imutáveis depois do merge:** uma migração que já está na `main` não muda. Corrija com uma migração nova.
- **Conflito de número:** se duas branches criarem a mesma versão, o goose recusa a versão duplicada e o `make check` quebra. Renumere a sua para depois da última da `main`.
