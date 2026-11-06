# Códigos de erro da API

Toda resposta de erro tem o formato `{"error":"<código>"}`. O código é o contrato com quem consome a API: é ele que um frontend traduz numa mensagem para o usuário. Mudar ou remover um código é uma mudança incompatível (veja a [ADR 0009](adr/0009-codigos-de-erro.md)).

## Todas as APIs

| Código | Status | Quando acontece |
|---|---|---|
| `internal_error` | 500 | erro inesperado no servidor |
| `invalid_json` | 400 | o corpo não é um objeto JSON válido, só com os campos esperados |
| `invalid_pagination` | 400 | o cursor ou o limite da listagem são inválidos |
| `name_required` | 400 | o nome está vazio |
| `name_too_long` | 400 | o nome tem mais de 100 caracteres |
| `invalid_name` | 400 | o nome tem caracteres de controle, como quebras de linha |

## Tenants

| Código | Status | Quando acontece |
|---|---|---|
| `slug_too_short` | 400 | o slug tem menos de 3 caracteres |
| `slug_too_long` | 400 | o slug tem mais de 63 caracteres |
| `invalid_slug` | 400 | o slug usa algo além de letras minúsculas, dígitos e hífens, ou não começa por letra |
| `slug_taken` | 409 | o slug já é usado por outro tenant |
| `tenant_not_found` | 404 | o tenant não existe |
| `tenant_conflict` | 409 | outra requisição alterou o tenant ao mesmo tempo |
