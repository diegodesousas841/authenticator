# ADR 0009: erros de negócio identificados por códigos

- **Status:** aceita
- **Data:** 2026-11-05

## Contexto

A API retorna erros como `{"error":"<código>"}`, sem texto, para que quem a consome traduza cada código numa mensagem para o usuário. Dois problemas impedem isso:

- **Um código cobre várias regras.** `invalid_client_settings` esconde quatro regras, e o texto que as diferenciava não é mais retornado.
- **O erro é identificado pelo texto.** No domínio ele é um `errors.New` em português, e o código só existe numa tabela da camada HTTP, copiada em cada contexto. Um erro de negócio sem linha na tabela responde `internal_error` com status 500.

## Opções avaliadas

| | Tabela de códigos na camada HTTP (hoje) | Erro com código e texto | Erro que é o próprio código |
|---|---|---|---|
| Onde o código nasce | longe da regra | na regra | na regra |
| Esquecer o mapeamento | vira 500 | não acontece | não acontece |
| Texto em português | nos sentinelas | nos sentinelas, sem ninguém para ler | só nos erros que não são de negócio |
| Tipo novo por contexto | não | sim | sim, de poucas linhas |

- **Tabela na camada HTTP:** mantém os dois problemas.
- **Erro com código e texto:** resolve, mas guarda um texto que a API não retorna e que os erros conhecidos não levam ao log.
- **Erro que é o próprio código:** uma única identidade para o erro, sem texto para manter.

## Decisão

- **Tipo:** cada contexto tem um `domain.Error`, uma `string` cujo valor é o código. Ele fica no domínio de cada contexto porque o domínio só importa a stdlib.

  ```go
  type Error string

  func (e Error) Error() string { return string(e) }
  func (e Error) Code() string  { return string(e) }

  const ErrInvalidSlug Error = "invalid_slug"
  ```

- **Um código por regra:** cada condição que a pessoa corrigiria de um jeito diferente tem o seu código, definido onde o erro nasce, no domínio ou na aplicação.
- **Formato:** `snake_case`, sem números, como `<assunto>_<problema>`, igual aos códigos do OAuth (`invalid_grant`).
- **Só regras de negócio:** invariantes internas, como um hash vazio, continuam `errors.New` em português e respondem 500.
- **Resposta HTTP:** fica em `internal/platform/httpserver`, que acha o código com `errors.As` contra `interface{ Code() string }` e não conhece nenhum contexto.
  - Um erro com código responde 400, a não ser que o contexto declare outro status (404, 409).
  - Um erro sem código responde `internal_error`, com o detalhe só no log.
  - Vale o primeiro código da cadeia de erros.
- **ID malformado:** a aplicação o traduz no erro de "não encontrado", porque um ID malformado nunca identificou nada.
- **Contrato:** `docs/error-codes.md` lista cada código, o status e quando ele acontece.

## Consequências

- Mudar ou remover um código é uma mudança incompatível, e o título do PR leva `!`.
- Quem consome a API precisa traduzir cada código, e um código novo sem tradução aparece cru.
- Os erros conhecidos não vão para o log, e a resposta só traz o código. O valor recusado só fica no erro embrulhado, que ninguém lê hoje.
- `domain.Error` se repete em cada contexto: é o custo de manter o domínio sem dependências.
- Os códigos do RFC 6749 no `/token` seguem o mesmo formato, mas têm valores definidos pela RFC.
