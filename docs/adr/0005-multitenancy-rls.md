# ADR 0005: multitenancy com `tenant_id` e Row-Level Security

- **Status:** aceita
- **Data:** 2026-10-30

## Contexto

O authenticator atende vários tenants, cada um com os seus usuários, clients, papéis e chaves de assinatura. Um vazamento entre tenants num servidor de autenticação é um incidente de segurança grave: um usuário de um tenant poderia ganhar um token de outro. O isolamento não pode depender de toda query lembrar do filtro.

Requisitos obrigatórios:

1. uma query sem filtro de tenant devolve zero linhas, em vez de dados de todos;
2. criar um tenant é um `INSERT`, sem DDL nem deploy;
3. uma única execução do `cmd/migrate` atualiza todos os tenants;
4. as conexões do pool são compartilhadas entre tenants sem vazar estado de uma requisição para outra.

Critérios de desempate:

- simplicidade de operação (backup, pool, migrações);
- isolamento verificável em teste de integração;
- nenhuma dependência nova.

## Opções avaliadas

| | `tenant_id` só na aplicação | `tenant_id` + RLS | Schema por tenant | Banco por tenant |
|---|---|---|---|---|
| Query sem filtro | vaza todos os tenants | zero linhas | depende do `search_path` | isolado |
| Criar tenant | `INSERT` | `INSERT` | `CREATE SCHEMA` + migrações | provisionar banco |
| Migrações | uma vez | uma vez | uma vez por schema | uma vez por banco |
| Pool | um | um | um, trocando `search_path` | um por tenant |
| Exportar/apagar um tenant | `DELETE` por tabela | `DELETE` por tabela | `DROP SCHEMA` | `DROP DATABASE` |

- **Só na aplicação:** é o mais simples, mas falha aberto. Basta um `WHERE` esquecido.
- **RLS:** o Postgres aplica o filtro em toda query, sem exceção. Custa disciplina na conexão: o papel da aplicação, a transação e a variável de sessão.
- **Schema e banco por tenant:** isolam mais, mas violam os requisitos 2 e 3 e multiplicam o custo de operação.

## Decisão

Banco único, com `tenant_id` em toda tabela de tenant, protegida por Row-Level Security.

- **Tabelas:**
  - toda tabela de tenant tem `tenant_id uuid NOT NULL`;
  - chaves primárias e estrangeiras incluem o `tenant_id`, por exemplo `PRIMARY KEY (tenant_id, id)`, para que uma FK nunca aponte para outro tenant.
- **Política**, criada na mesma migração da tabela:
  ```sql
  ALTER TABLE users ENABLE ROW LEVEL SECURITY;
  ALTER TABLE users FORCE ROW LEVEL SECURITY;
  CREATE POLICY tenant_isolation ON users
    USING (tenant_id = (SELECT nullif(current_setting('app.tenant_id', true), '')::uuid))
    WITH CHECK (tenant_id = (SELECT nullif(current_setting('app.tenant_id', true), '')::uuid));
  ```
  - O `nullif` é necessário porque, depois de uma transação que usou `set_config` local, a variável volta como `''`. Sem tenant definido, a comparação dá `NULL` e nenhuma linha passa.
  - O subselect faz o Postgres calcular a expressão uma vez por query, como um parâmetro, e não uma vez por linha. Os índices das tabelas de tenant começam por `tenant_id`, para que a política use o índice.
- **Papéis do banco:**
  - `cmd/migrate` conecta com o papel dono das tabelas;
  - os demais entrypoints conectam com um papel só de DML, sem `SUPERUSER` nem `BYPASSRLS`;
  - superusuário ignora RLS mesmo com `FORCE`, por isso o papel `app` do compose atual não serve para a aplicação.
- **Tenant explícito:**
  - o adaptador de entrada resolve o tenant pelo caminho (`/t/{slug}/...`) e o passa no input do caso de uso;
  - o tenant segue explícito nas portas, por exemplo `Users.FindByEmail(ctx, tenantID, email)`;
  - nada viaja escondido no `context.Context`, conforme a regra do domínio no [`AGENTS.md`](../../AGENTS.md) de receber os valores como parâmetro.
- **Transação por operação:** um helper em `internal/platform/postgres` abre a transação, executa `SELECT set_config('app.tenant_id', $1, true)` e roda a função do adaptador. O `true` limita a variável à transação, e a conexão volta limpa ao pool. `SET` de sessão é proibido.
- **Nada lento dentro da transação:** a conexão fica presa enquanto a transação dura. Hash de senha (argon2id), assinatura de token e chamadas externas rodam fora dela: o adaptador lê ou grava, e o caso de uso faz o resto.
- **Tabela global:** `tenants` é a única tabela sem RLS, porque o slug é resolvido antes de se conhecer o tenant. Só o contexto `tenant` a acessa.

## Consequências

- Todo acesso ao banco de tenant passa pelo helper. Cada repositório tem um teste de integração que grava no tenant A e prova que o tenant B não enxerga o dado.
- O compose e o CI ganham um segundo papel de banco (migração × aplicação), e os testes de integração conectam com o papel da aplicação. Esse é o primeiro passo do roadmap.
- O `cmd/migrate` e os outros entrypoints passam a ter URLs de banco diferentes.
- O vizinho barulhento não está resolvido: um tenant grande divide CPU e I/O com os outros. Se virar problema, o caminho é particionar por `tenant_id`.
- Apagar ou exportar um tenant é um `DELETE` por tabela, em ordem de FK.
