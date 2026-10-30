# ADR 0001: chi como roteador HTTP

- **Status:** aceita
- **Data:** 2026-10-24

## Contexto

A aplicação precisa de uma biblioteca para tratar o protocolo HTTP no entrypoint `cmd/api`. Ela deve conviver com outros entrypoints (por exemplo, um worker de fila) sem vazar para eles, e respeitar as camadas descritas na seção Arquitetura do [`AGENTS.md`](../../AGENTS.md).

Requisitos obrigatórios:

1. rotas com parâmetros dinâmicos, como `/pedido/{id}`;
2. middlewares globais e middlewares específicos por rota;
3. declaração de rota fácil e intuitiva.

Critérios de desempate:

- handlers compatíveis com `net/http`, para testar com `httptest` e não prender o código ao framework;
- poucas dependências transitivas, o que diminui a superfície do `govulncheck`;
- projeto mantido e estável.

## Opções avaliadas

Versões vigentes em outubro de 2026.

| | `net/http` ServeMux | chi v5.5 | gin v1.12 | echo v5 | fiber v3 |
|---|---|---|---|---|---|
| Parâmetro dinâmico | `GET /pedido/{id}` | `/{id}`, com regex opcional `{id:[0-9]+}` | `/:id` | `/:id` | `/:id` |
| Middleware global | à mão, embrulhando o mux | `r.Use(mw)` | `r.Use(mw)` | `e.Use(mw)` | `app.Use(mw)` |
| Middleware por rota | à mão (`mw(h)`), sem grupos | `r.With(mw).Get(...)`, `r.Group`, `r.Route` | `r.GET(p, mw, h)` e grupos | por rota e grupos | por rota e grupos |
| Declaração | método dentro da string | `r.Get("/{id}", h)` | `r.GET("/:id", h)` | `e.GET("/:id", h)` | `app.Get("/:id", h)` |
| Tipo do handler | `http.Handler` | `http.Handler` | `func(*gin.Context)` | `func(*echo.Context) error` | `func(fiber.Ctx) error` |
| Base | stdlib | stdlib | stdlib | stdlib | fasthttp |
| Dependências externas | nenhuma | nenhuma | muitas (validator, codecs JSON, protobuf, bson) | algumas | fasthttp e outras |

Leitura de cada opção:

- **`net/http` ServeMux:** desde o Go 1.22, atende o requisito 1. Os requisitos 2 e 3 exigiriam escrever e manter um pequeno roteador próprio para grupos e cadeias de middleware.
- **chi:** atende os três requisitos. Os handlers são `http.HandlerFunc` comuns, e o chi preenche `r.PathValue`, a API de parâmetros da stdlib.
- **gin:** atende os três requisitos, mas os handlers passam a depender de `*gin.Context`, e a árvore de dependências é a maior entre as opções.
- **echo:** atende os três requisitos, com o mesmo acoplamento ao contexto próprio. A v5 é uma major recente, e a v4 sai de suporte em 31/12/2026.
- **fiber:** atende os três requisitos, mas roda sobre fasthttp, fora do ecossistema `net/http`. Os testes usam `app.Test` no lugar de `httptest`, e middlewares padrão precisam de adaptador.

## Decisão

Usar **`github.com/go-chi/chi/v5`**.

Exemplo de declaração:

```go
r := chi.NewRouter()
r.Use(middleware.RequestID)          // global
r.Get("/pedidos/{id}", buscar)       // id = r.PathValue("id")
r.With(auditoria).Post("/pedidos", criar) // só nesta rota
```

## Consequências

- Os handlers não importam o chi: leem parâmetros com `r.PathValue` e recebem `http.ResponseWriter` e `*http.Request`. Trocar de roteador significa reescrever só os arquivos que declaram as rotas.
- Testes de infraestrutura HTTP usam `httptest`, como o `AGENTS.md` pede.
- O módulo ganha uma dependência sem dependências transitivas.
- O chi fica confinado a `internal/*/infrastructure/http`, `internal/platform/httpserver` e `cmd/api`, verificado pelo teste em `internal/architecture`. Um worker nunca carrega o roteador.
- Middlewares prontos do pacote `chi/v5/middleware` (`RequestID`, `Recoverer`, `Timeout`, ...) podem ser usados direto, porque seguem a assinatura `func(http.Handler) http.Handler` da stdlib.
