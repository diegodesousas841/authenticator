# ADR 0004: bootstrap por contexto para compor os entrypoints

- **Status:** aceita
- **Data:** 2026-10-29

## Contexto

Sem uma convenção, o `cmd/api/main.go` monta cada contexto à mão: importa a `application`, a `infrastructure/http` e a `infrastructure/postgres` do contexto, instancia repositórios, casos de uso e handlers, e o `newRouter` recebe um parâmetro por contexto. Com N contextos, o `main.go` ganha cerca de 3N imports e 6N linhas de wiring, e o mesmo acontece num futuro `cmd/worker`.

Requisitos obrigatórios:

1. o `main.go` cresce no máximo um import e uma linha por contexto;
2. nada de `init()`, registro global ou estado global (regras de SOLID no [`AGENTS.md`](../../AGENTS.md));
3. um entrypoint continua sem carregar a infraestrutura de entrada de outro (o `cmd/worker` não puxa o `infrastructure/http` nem o chi).

Critérios de desempate:

- o wiring continua explícito e legível, sem mágica de reflexão;
- nenhuma ferramenta ou dependência nova;
- verificável pelo teste em `internal/architecture`.

## Opções avaliadas

| | Um arquivo por contexto no `cmd` | Bootstrap por contexto | Google Wire | Uber fx |
|---|---|---|---|---|
| Imports no `main.go` por contexto | 0 no `main.go`, mas ~3 no pacote `cmd/api` | 1 | 1 ou mais, no `wire.go` | 1 ou mais |
| Quem conhece o wiring do contexto | o `cmd` | o próprio contexto | o grafo gerado | o container, em runtime |
| Estado global ou `init()` | não | não | não | container com ciclo de vida próprio |
| Ferramenta ou dependência nova | não | não | gerador de código | biblioteca com reflexão |
| Muda as regras de arquitetura | não | sim, camada nova | não | não |

Leitura de cada opção:

- **Um arquivo por contexto no `cmd`:** o mais barato. O `main.go` encurta, mas o pacote `cmd/api` continua importando a infraestrutura de todos os contextos, e o wiring de um contexto fica longe dele.
- **Bootstrap por contexto:** cada contexto entrega, por entrypoint, uma função que monta o que aquele processo precisa. Exige uma camada nova nas regras de dependência.
- **Wire:** resolve o grafo em tempo de compilação, mas acrescenta um gerador ao ciclo de build e esconde o wiring num arquivo gerado.
- **fx:** resolve o grafo em runtime por reflexão. Os erros de wiring só aparecem ao subir o processo, e o ciclo de vida do container concorre com o graceful shutdown que os entrypoints já fazem.

## Decisão

Criar a camada **bootstrap**, em `internal/<contexto>/bootstrap/<entrypoint>/`.

- Cada pacote monta os repositórios, os casos de uso e os adaptadores de entrada do contexto para **um** entrypoint, por exemplo `internal/order/bootstrap/api` para o `cmd/api`. Um pacote por entrypoint impede que o `cmd/worker` carregue o HTTP transitivamente.
- O prefixo HTTP do contexto fica em `Prefix`, ao lado de `Routes` em `infrastructure/http`, e o bootstrap só o repassa. O caminho completo de uma rota se lê num arquivo só.
- Os recursos compartilhados do processo (logger, pool do banco) chegam por um `Deps` de `internal/platform`. O `main.go` cria o `Deps` e passa a cada contexto.
- Regras de dependência, verificadas em `internal/architecture`:
  - o bootstrap importa a stdlib, terceiros, o `domain`, a `application` e qualquer `infrastructure` do mesmo contexto e o `platform`, mas nunca outro contexto nem `cmd`;
  - `internal/<contexto>/bootstrap/<entrypoint>` só é importado por `cmd/<entrypoint>`;
  - as bibliotecas confinadas (chi, pgx, goose) continuam fora do bootstrap. O pool chega por um tipo de `internal/platform/postgres`.

## Consequências

- Um contexto novo no `cmd/api` custa um import e uma linha no `main.go`.
- Só o `cmd` conhece mais de um contexto. Se `order` precisar de um caso de uso de `payment`, o `cmd` o obtém do bootstrap de `payment` e o passa explicitamente ao de `order`.
- Quando um contexto precisar de variáveis de ambiente próprias, a função do bootstrap passa a recebê-las (`getenv`) e a devolver um erro. A configuração do processo (endereço, prazo de shutdown, URL do banco) continua no `main.go`.
- O bootstrap não tem regra de negócio nem handler: só composição, como o `main.go`. O teste dele cobre a montagem (prefixo e rotas), e o comportamento fica nos testes de cada camada.
