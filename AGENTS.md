# Padrões de desenvolvimento

Regras válidas para qualquer pessoa ou agente que trabalhe neste repositório.

## Fluxo de branches

- `main` é a única branch de longa duração e deve estar sempre estável.
- Toda mudança na base de código, pedida por uma pessoa ou feita por um agente, segue este fluxo: branch no padrão abaixo, commits e PR para a `main`. Vale para qualquer tamanho de mudança, inclusive uma linha de documentação.
- Todo trabalho sai da `main` atualizada, numa branch `<tipo>/<descricao-curta>`. O `<tipo>` segue o [Conventional Commits](https://www.conventionalcommits.org/pt-br/v1.0.0/) e é o mesmo do título do PR (lista em [Pull Requests pequenos](#pull-requests-pequenos)). Por exemplo:
  - `feat/<descricao-curta>`: funcionalidade nova ou melhoria.
  - `fix/<descricao-curta>`: correção de defeito.
  - `docs/`, `refactor/`, `test/`, `ci/`, `build/` e `chore/` para os demais tipos.
- Use kebab-case na descrição, por exemplo `feat/health-endpoint`. O `!` de mudança incompatível vai só no título do PR, nunca no nome da branch.
- A integração acontece só por Pull Request para a `main`. Nunca faça commit ou push direto na `main`.
- Exceção: numa stack (veja [Tarefas grandes: stacks](#tarefas-grandes-stacks)), só a primeira camada sai da `main`. Cada camada seguinte sai da anterior e tem o PR apontando para ela. Tudo chega à `main` pelo merge da stack.
- O merge é sempre **squash** (o repositório só permite esse tipo). O título do PR vira a mensagem do commit na `main`, e a branch é apagada automaticamente.

```sh
git switch main && git pull
git switch -c feat/minha-feature
# ... commits ...
git push -u origin feat/minha-feature
gh pr create --base main
```

## Pull Requests pequenos

Todo PR precisa poder ser revisado por uma pessoa de uma vez, sem pressa e sem perder o fio.

- **Um propósito por PR.** Se a descrição precisa de "e também", são dois PRs.
- **Tamanho:** mire em até ~400 linhas alteradas, sem contar arquivos gerados (`go.sum`, código gerado). Passou disso, divida, ou justifique na descrição por que não dá.
- **Separe o mecânico do lógico.** Refatoração, renomeação, formatação em massa e atualização de dependências vão em PRs próprios, nunca misturados com mudança de comportamento.
- **Tarefa grande vira stack.** Quando a tarefa não cabe num PR pequeno, quebre em passos menores e encadeie com uma stack do GitHub (próxima seção). Se for preciso entregar algo incompleto, deixe atrás de um ponto de entrada ainda não ligado, em vez de segurar um PR gigante.
- **Antes de começar** uma tarefa grande, o agente propõe a divisão em camadas e espera concordância. Se perceber no meio do caminho que o PR está crescendo demais, para e propõe a divisão em vez de continuar.
- **Título do PR** em [Conventional Commits](https://www.conventionalcommits.org/pt-br/v1.0.0/): `<tipo>: <descrição>`. O tipo fica em inglês, a descrição em português, no presente e sem ponto final.
  - Tipos: `feat` (funcionalidade), `fix` (correção), `docs`, `refactor`, `test`, `ci`, `build` (imagem, ferramentas, dependências) e `chore`.
  - Mudança incompatível: `!` depois do tipo, por exemplo `feat!: remove endpoint v1`.
  - Exemplos: `feat: adiciona endpoint de health`, `fix: corrige timeout na conexão`.
- **Descrição do PR:** siga o `.github/pull_request_template.md`:
  - o quê e por quê;
  - como foi verificado;
  - por onde começar a revisão, quando houver mais de um arquivo importante.
- **Commits** devem contar a história: cada um com uma mudança coerente e mensagem clara, no mesmo formato do título. Nada de "wip" ou "fix" soltos no PR final.

## Tarefas grandes: stacks

Uma stack é uma cadeia de PRs pequenos e dependentes: cada camada é revisada sozinha, mas uma se apoia na outra. Use a extensão oficial [`gh stack`](https://docs.github.com/en/pull-requests/how-tos/stacked-pull-requests), que ainda está em preview.

- **Cada camada segue as regras de PR pequeno:** um propósito, até ~400 linhas, `make check` verde *naquela camada*. A ordem vai da base para o topo, seguindo as camadas da [arquitetura](#arquitetura): domínio → aplicação → integração.
- **Nomes:** prefixo normal e um slug comum à tarefa, por exemplo `feat/auth-domain`, `feat/auth-application`, `feat/auth-integration`.
- **Merge:** sempre de baixo para cima, feito por uma pessoa (interface do GitHub ou `gh stack merge`). O agente nunca faz merge sem pedido explícito.
- `git` e `gh` rodam no host, não no container. Em scripts e agentes, defina `GH_STACK_NO_UPDATE_NOTIFIER=1`.

```sh
gh extension install github/gh-stack          # uma vez por máquina
git switch main && git pull
gh stack init feat/auth-domain             # 1ª camada, base main
# ... commits ... make check
gh stack add -Am "Casos de uso de autenticação" feat/auth-application   # próxima camada, sobre a anterior
# ... commits ... make check
gh stack submit --auto --open                 # push + cria/atualiza os PRs encadeados
gh stack view                                 # estado da stack
```

- **Ajuste pedido na revisão:** vá para a camada (`gh stack checkout <pr>` ou `gh stack down`/`up`), faça o commit, depois `gh stack rebase` para propagar às camadas de cima, e `gh stack push`.
- **Depois de um merge:** `gh stack sync --prune` atualiza a `main`, rebaseia o que sobrou e apaga as branches mergeadas.
- **Códigos de saída:**
  - `3` é conflito de rebase: resolva, faça `git add` e rode `gh stack rebase --continue`.
  - `9` significa que as stacks não estão habilitadas no repositório. Nesse caso, não improvise. Avise a pessoa e siga em sequência: abra a primeira camada contra a `main`, espere o merge e só então crie a próxima branch a partir da `main` atualizada.

## Arquitetura

O código se organiza em três camadas lógicas: **domínio**, **aplicação** e **infraestrutura**. As dependências apontam sempre para dentro: a infraestrutura conhece a aplicação, a aplicação conhece o domínio, e o domínio não conhece ninguém.

### Layout

Cada contexto de negócio (`order`, `payment`, ...) tem as suas três camadas, mais o bootstrap que as compõe para cada entrypoint:

```
internal/<contexto>/domain/                        regras de negócio
internal/<contexto>/application/                   casos de uso e portas (interfaces)
internal/<contexto>/infrastructure/<tecnologia>/   http, grpc, worker, postgres, ...
internal/<contexto>/bootstrap/<entrypoint>/        composição do contexto para um entrypoint: api, worker, ...
internal/platform/<recurso>/                       infraestrutura transversal: servidores, logging, tracing, métricas, config
cmd/<entrypoint>/main.go                           composição de um processo: api, migrate, worker, ...
migrations/                                        migrações SQL do banco (goose), embutidas no cmd/migrate
docs/adr/                                          decisões de arquitetura (ADRs)
```

### Responsabilidades

- **Domínio:** entidades, value objects, invariantes, erros e serviços de domínio. Não faz I/O. Relógio, IDs e aleatoriedade chegam como valor ou parâmetro, nunca são lidos de dentro.
- **Aplicação:** os casos de uso, que orquestram o domínio. Cada caso de uso é um tipo, por exemplo `type CreateOrder struct` com `Execute(ctx, CreateOrderInput) (CreateOrderOutput, error)`.
  - Entrada e saída são DTOs próprios, nunca tipos de HTTP, gRPC ou banco.
  - A aplicação declara as **portas** de que precisa (repositórios, gateways, publicadores, relógio) como interfaces, no próprio pacote. Em Go, a interface fica com quem a consome.
- **Infraestrutura:** tudo que fala com algo fora do processo.
  - Adaptadores de **entrada**: handler HTTP, servidor gRPC e consumer de worker, que convertem o protocolo em DTO e chamam o caso de uso.
  - Adaptadores de **saída**: banco, filas e clientes de APIs externas, que implementam as portas.
  - `internal/platform/` guarda o que é compartilhado entre contextos (servidores, observabilidade, config) e não conhece nenhum contexto.
- **Bootstrap:** a composição do contexto para **um** entrypoint (veja [ADR 0004](docs/adr/0004-bootstrap-por-contexto.md)). Recebe os recursos compartilhados do processo (logger, pool do banco), monta repositórios, casos de uso e adaptadores de entrada, e devolve o que o entrypoint vai servir. Não tem regra de negócio nem handler.

### Regras de dependência

| Pacote em        | Pode importar                                                                                                  |
|------------------|----------------------------------------------------------------------------------------------------------------|
| `domain`         | só a stdlib sem I/O                                                                                            |
| `application`    | a stdlib sem I/O e o `domain` do mesmo contexto                                                                |
| `infrastructure` | a stdlib, terceiros, `domain`, `application` e a própria tecnologia do mesmo contexto, `platform` e a `application` de outro contexto |
| `bootstrap`      | a stdlib, terceiros, `domain`, `application` e qualquer `infrastructure` do mesmo contexto, e `platform`       |
| `platform`       | a stdlib e terceiros, nunca um contexto                                                                        |
| `cmd`            | tudo, menos o `bootstrap` de outro entrypoint                                                                  |

- Todo pacote pode importar subpacotes da própria camada no mesmo contexto, por exemplo `domain/money` dentro do `domain`.
- "Stdlib sem I/O" exclui `database/...`, `net/...`, `os/...` e `syscall`. Quem fala com o mundo externo é a infraestrutura, através das portas. As exceções são `net/url` e `net/netip`, que só interpretam texto, sem I/O.
- Domínio e aplicação não usam bibliotecas de terceiros. Uma exceção (por exemplo uma lib de UUID) precisa de um PR próprio, com a justificativa.
- Um contexto não importa outro diretamente. Quando `order` precisa de `payment`, a aplicação de `order` declara uma porta, e a infraestrutura de `order` a implementa chamando a `application` de `payment`.
- `internal/<contexto>/bootstrap/<entrypoint>` só é importado por `cmd/<entrypoint>`, para que um entrypoint não carregue a infraestrutura de entrada de outro. O bootstrap é o único pacote de um contexto que junta mais de uma tecnologia.
- As tecnologias de infraestrutura são isoladas entre si. `order/infrastructure/http` não importa `order/infrastructure/worker` nem `order/infrastructure/postgres`, e vice-versa: elas só se encontram pela `application`. Subpacotes da mesma tecnologia (`http/dto`) são liberados.
- Algumas bibliotecas são confinadas à sua tecnologia. O roteador HTTP (`github.com/go-chi/chi/v5`, veja [ADR 0001](docs/adr/0001-roteador-http.md)) só pode ser importado em `internal/*/infrastructure/http`, `internal/platform/httpserver` e `cmd/api`. O driver do Postgres (`github.com/jackc/pgx/v5`, veja [ADR 0002](docs/adr/0002-driver-postgres.md)) só pode ser importado em `internal/*/infrastructure/postgres` e `internal/platform/postgres`: os entrypoints recebem o pool de `postgres.Open` e o repassam sem importar o pgx. O goose (`github.com/pressly/goose/v3`, veja [ADR 0003](docs/adr/0003-migracoes.md)) fica só em `internal/platform/postgres`. O argon2 (`golang.org/x/crypto/argon2`, veja [ADR 0007](docs/adr/0007-perfil-oauth.md)) fica só em `internal/*/infrastructure/argon2`, e o go-jose (`github.com/go-jose/go-jose/v4`, mesma ADR) só em `internal/*/infrastructure/jose`.
- **Verificação:** o teste em `internal/architecture` aplica esta tabela a todo `.go` do módulo, testes incluídos, e quebra o `make check` ao achar um import proibido. Mudar uma regra é mudar a tabela e o teste (`rules.go`, inclusive `allowedThirdParty` e `restrictedThirdParty`) no mesmo PR.

### Entrypoints

A aplicação pode ter mais de um processo, por exemplo um servidor HTTP e um worker que consome uma fila. Cada processo é um **entrypoint** isolado.

- **Um binário por entrypoint**, em `cmd/<entrypoint>/main.go`: `cmd/api` para o servidor HTTP, `cmd/migrate` para as migrações do banco e, quando houver fila, `cmd/worker`. Cada um escala e faz deploy separado. O `cmd/migrate` roda antes dos demais num deploy, e o advisory lock dele impede que duas réplicas migrem juntas.
- O `main.go` só faz composição: lê a configuração do processo, abre os recursos compartilhados (banco, servidor), chama o bootstrap de cada contexto que **aquele** processo serve e roda. Não tem regra de negócio nem handler, e um contexto novo custa um import e uma linha.
- Só o `cmd` conhece mais de um contexto. Quando o bootstrap de `order` precisa de algo de `payment`, o `cmd` o obtém do bootstrap de `payment` e o passa explicitamente.
- Um entrypoint só importa a infraestrutura de entrada que ele serve. O `cmd/worker` não importa `infrastructure/http` nem o roteador, e o `cmd/api` não importa `infrastructure/worker`. Casos de uso e adaptadores de saída podem ser compartilhados entre entrypoints.
- **Graceful shutdown é obrigatório.** Ao receber SIGINT ou SIGTERM, o processo:
  1. para de aceitar trabalho novo;
  2. termina o que está em andamento, dentro de um prazo configurável;
  3. sai com código 0, ou com código diferente de zero se o prazo estourou.
- No HTTP, o servidor fica em `internal/platform/httpserver` e cada contexto declara as suas rotas em `internal/<contexto>/infrastructure/http`. O `internal/<contexto>/bootstrap/api` as entrega, e o `cmd/api` as monta com `Mount`.
- O prefixo em que o contexto é montado (`/orders`) fica ao lado das rotas, na constante `Prefix` do mesmo arquivo que declara `Routes`. Assim, o caminho completo de uma rota se lê num arquivo só. O bootstrap repassa `<contexto>http.Prefix` e não escreve caminhos.
- Os handlers são `http.HandlerFunc` e leem parâmetros com `r.PathValue("id")`: só o arquivo que declara as rotas conhece o chi.

```go
// internal/order/infrastructure/http/routes.go
const Prefix = "/orders"               // onde o cmd/api monta estas rotas

func Routes(h *Handlers) http.Handler {
	r := chi.NewRouter()
	r.Use(authenticated)                 // vale para todo o contexto
	r.Get("/{id}", h.Get)                // id = r.PathValue("id")
	r.With(audit).Post("/", h.Create)    // só nesta rota
	return r
}

// internal/order/bootstrap/api/api.go
func Module(d app.Deps) httpserver.Module {
	h := orderhttp.NewHandlers(application.NewCreateOrder(orderpg.NewOrders(d.DB)))
	return httpserver.Module{Prefix: orderhttp.Prefix, Handler: orderhttp.Routes(h)}
}

// cmd/api/main.go
r := httpserver.NewRouter()             // middlewares globais
for _, m := range []httpserver.Module{orderapi.Module(deps), paymentapi.Module(deps)} {
	r.Mount(m.Prefix, m.Handler)
}
```

### Metodologias obrigatórias

- **TDD:** vermelho, verde, refatorar. Nenhum código de produção nasce sem um teste que falhou antes.
  - O teste e a implementação vão no mesmo commit, já que todo commit precisa de `make check` verde.
  - Em "Como foi verificado", o PR diz quais testes guiaram a mudança.
- **Testes por camada:**
  - domínio: testes unitários puros, sem dublês;
  - aplicação: as portas são substituídas por fakes escritos à mão no próprio teste, sem framework de mock;
  - infraestrutura: `httptest` para HTTP e `bufconn` para gRPC. Dependências externas reais (banco, fila) ficam em testes de integração.
- **Clean Code:**
  - nomes que revelam a intenção;
  - funções curtas, com uma responsabilidade;
  - erros sempre tratados e embrulhados com contexto (`fmt.Errorf("...: %w", err)`);
  - constantes nomeadas no lugar de números mágicos;
  - comentário só para explicar o porquê, nunca para repetir o código.
- **SOLID em Go:**
  - **S**: um motivo de mudança por tipo e por pacote.
  - **O**: comportamento novo entra como nova implementação de uma interface, não como mais um `case` num `switch` de tipo.
  - **L**: toda implementação de uma porta respeita o contrato que a aplicação espera, inclusive os erros.
  - **I**: interfaces pequenas, declaradas por quem consome, só com os métodos que ele usa.
  - **D**: camadas internas definem as portas e a infraestrutura as implementa. Dependências entram pelo construtor, sem estado global nem `init()`.

### Uma camada por tarefa

- Cada tarefa, e portanto cada PR, toca **uma camada de um contexto**.
- A **integração** entre camadas é sempre uma tarefa à parte. Ela contém os adaptadores de infraestrutura que importam `application` ou `domain` (de entrada e de saída), o `bootstrap` do contexto e a linha que o liga em `cmd/`. Se passar de ~400 linhas, divida por adaptador.
- As portas nascem no PR da aplicação, que fica testável com fakes antes de existir qualquer infraestrutura.
- Código de infraestrutura que não conhece as camadas (cliente, conexão, servidor em `platform`) é uma tarefa de infraestrutura comum.
- Uma funcionalidade nova vira uma stack que segue as camadas de dentro para fora, por exemplo `feat/order-domain` → `feat/order-application` → `feat/order-infra` (se houver) → `feat/order-integration`.
- Ao propor a divisão de uma tarefa, o agente diz a camada de cada passo.

## Idioma

- **Em inglês:** tudo que é código.
  - identificadores (tipos, funções, variáveis, constantes) e nomes de pacote e de arquivo;
  - rotas HTTP, campos de JSON, tabelas e colunas do banco e nomes de migração;
  - códigos de erro expostos (`"division_by_zero"`), inclusive os erros de negócio, que são o próprio código (veja [ADR 0009](docs/adr/0009-codigos-de-erro.md));
  - nomes de teste.
- **Em português:** o que é texto para pessoas.
  - comentários e mensagens de log;
  - mensagens dos demais erros, como invariantes internas e o contexto de um `fmt.Errorf`;
  - documentação (README, ADRs, este arquivo);
  - a descrição de títulos de PR e commits. O tipo do Conventional Commits continua em inglês.
- A regra vale para o código novo. Traduzir código existente é um PR próprio, de `refactor`.

## Ambiente de desenvolvimento

O ambiente é containerizado. Todo comando Go (build, test, run, go mod) roda dentro do container, nunca com o Go do host.

- Versão do Go: a imagem (`.devcontainer/Dockerfile`, atualizada pelo Dependabot) define o toolchain. A diretiva `go` do `go.mod` é a versão **mínima** suportada (hoje 1.27.3) e só sobe de propósito, nunca acima da imagem.

### Ferramentas

golangci-lint, govulncheck, gopls e dlv vêm instalados na imagem, com versões fixadas em `tools/go.mod` (módulo separado, para não misturar dependências com as do projeto). O gopls fica sozinho em `tools/gopls/go.mod`, porque exige uma versão exata de `golang.org/x/tools` que conflita com a do golangci-lint.

- Nunca instale ferramentas no host nem com `go install` solto.
- **Atualizar:** `make tools-update`, depois `make image` e `make check`, num PR próprio (`build: atualiza ferramentas`). O Dependabot **não** cobre isso, porque ainda não suporta a diretiva `tool` ([dependabot-core#12050](https://github.com/dependabot/dependabot-core/issues/12050)).
- **Adicionar:** `make shell`, depois `cd tools && go get -tool <pacote>@<versão>`, e então `make image`. Se a ferramenta conflitar com as outras, dê a ela um módulo próprio em `tools/<nome>/` e inclua no Dockerfile. O `make tools-update` já encontra o módulo novo sozinho.
- Regras de lint e formatação ficam em `.golangci.yml`.

### Comandos

Use sempre os alvos do `Makefile`, nunca o comando equivalente direto. Eles funcionam no host (delegam ao container via `docker compose`) e dentro do container (rodam direto).

| Comando                   | O que faz                                                               |
|---------------------------|-------------------------------------------------------------------------|
| `make help`               | Lista os comandos disponíveis                                           |
| `make image`              | Constrói a imagem do ambiente                                           |
| `make up`                 | Deixa o container e o banco de pé; os comandos passam a usar `exec`     |
| `make down`               | Para os containers (mantém os caches e os dados do banco)               |
| `make shell`              | Abre um shell no container (só no host)                                 |
| `make build`              | Compila todos os pacotes                                                |
| `make run`                | Executa um entrypoint (`make run CMD=api ARGS="..."`)                   |
| `make migrate`            | Aplica as migrações pendentes (veja `migrations/README.md`)             |
| `make migrate-down`       | Desfaz a última migração aplicada                                       |
| `make migrate-status`     | Lista as migrações aplicadas e pendentes                                |
| `make migrate-new NAME=x` | Cria a próxima migração, `migrations/NNNNN_x.sql`                       |
| `make test`               | Roda os testes com `-race -shuffle=on`                                  |
| `make cover`              | Roda os testes e mostra a cobertura por função                          |
| `make fmt`                | Formata o código (gofumpt + goimports)                                  |
| `make fmt-file FILE=x.go` | Formata um arquivo só                                                   |
| `make fmt-check`          | Falha se algum arquivo não estiver formatado                            |
| `make vet`                | Análise estática com `go vet`                                           |
| `make lint`               | Roda o golangci-lint                                                    |
| `make vuln`               | Procura vulnerabilidades conhecidas (govulncheck)                       |
| `make tidy`               | Ajusta `go.mod` e `go.sum` (projeto e `tools/`)                         |
| `make tools-update`       | Atualiza as ferramentas de `tools/` para a mais recente                 |
| `make rename MODULE=...`  | Adapta o template a um projeto novo (caminho do módulo)                 |
| `make repo-setup`         | Aplica a política de merge no repo do GitHub (só no host)               |
| `make check`              | Portão de qualidade: fmt-check, vet, lint, test, vuln                   |
| `make clean`              | Remove containers e volumes, inclusive os dados do banco (só no host)   |

Se precisar de um comando recorrente que não existe, adicione um alvo ao `Makefile` (com comentário `##`) e a esta tabela no mesmo PR.

## Critério de pronto

- `make check` precisa estar verde antes de qualquer commit ou PR. O CI roda o mesmo comando, na mesma imagem.
- Não silencie o lint com `//nolint` sem dizer qual linter e por quê (`//nolint:gosec // motivo`). Corrija o código sempre que possível.
- No Claude Code, um hook formata cada `.go` logo após a edição. Mesmo assim, `make check` é o que vale.

## Travas para agentes (Claude Code)

Como a `main` não tem proteção no GitHub (repositório privado no plano gratuito), as regras acima são garantidas localmente por `.claude/settings.json` e `.claude/hooks/`:

| Situação                                | O que acontece                                     |
|-----------------------------------------|----------------------------------------------------|
| `go ...` ou `gofmt ...` no host         | Negado. Use os alvos do `make`.                    |
| `git commit` ou `git push` na `main`    | Bloqueado pelo hook `guard-git.sh`, com explicação |
| `git push` com destino `main`           | Bloqueado pelo hook `guard-git.sh`                 |
| `git commit` ou `git push` numa branch fora do padrão `<tipo>/<descricao>` | Bloqueado pelo hook `guard-git.sh` |
| `make ...`, `git status/diff/log/branch`, `gh pr view/checks` | Liberado sem confirmação     |
| Editar um `.go`                         | Formatado na hora pelo hook `format-go.sh`         |
| Import que quebra as regras de camada   | `make check` falha no teste `internal/architecture` |

- Os hooks precisam de `jq` e Docker no host. Se faltar algum, o hook avisa e não bloqueia.
- Ao receber um pedido de mudança, o agente cria a branch antes de editar e entrega o trabalho como PR.
- Crie a branch num comando separado do commit. O guard olha a branch atual do repositório do comando (o do `git -C <dir>` ou, sem ele, o diretório atual), então `git switch -c x && git commit` na `main` é bloqueado.
- Não contorne as travas. Se uma delas estiver errando, corrija o hook num PR.
