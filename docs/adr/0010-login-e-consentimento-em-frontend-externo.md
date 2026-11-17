# ADR 0010: login e consentimento num frontend externo, por uma API JSON

- **Status:** aceita
- **Data:** 2026-11-16
- **Emenda:** a [ADR 0007](0007-perfil-oauth.md), que previa as páginas de login e consentimento servidas pelo próprio `cmd/api`.

## Contexto

O `authorization_code` precisa de páginas em que o usuário entra com e-mail e senha e aprova o acesso de um client. O frontend não fica neste repositório: ele é uma SPA de outro projeto, que conversa com o authenticator por uma API JSON.

Três problemas aparecem quando as páginas saem do authenticator:

- **Cookie entre sites.** A sessão de login precisa de um cookie do authenticator. Uma SPA em outro site só o recebe com `SameSite=None`, que os navegadores bloqueiam cada vez mais como cookie de terceiro.
- **CSRF de login.** Se uma resposta da API bastasse para logar o navegador, um atacante poderia logar a vítima na conta dele, mandando um link com o resultado do próprio login.
- **Onde fica a página.** O `/authorize` precisa saber para onde mandar o navegador.

## Opções avaliadas

| | API JSON com cookie de sessão | API JSON sem cookie, com navegação de volta | Formulário que posta direto no authenticator |
|---|---|---|---|
| Frontend | SPA | SPA | qualquer página |
| Cookie da sessão | entre sites, `SameSite=None` | primário, gravado numa navegação | primário |
| CORS | com credenciais | sem credenciais | não precisa |
| CSRF | precisa de token na API | a API não tem cookie para abusar | precisa de token no formulário |

- **API JSON com cookie:** quebra quando o navegador bloqueia cookie de terceiro e abre o CSRF na API inteira.
- **Formulário direto:** simples, mas não é o modelo de SPA que o frontend quer.
- **API JSON sem cookie:** a SPA troca o desafio por um verificador de uso único, e o cookie só é gravado quando o navegador volta ao authenticator numa navegação normal, que o trata como primário.

## Decisão

API JSON sem cookie, com navegação de volta.

### Fluxo

1. O client manda o navegador ao `GET /t/<slug>/authorize`. O authenticator valida o pedido, grava um **pedido de autorização** e um cookie que prende o pedido ao navegador.
2. Sem sessão válida, o navegador vai para `LOGIN_UI_URL?login_challenge=<desafio>&tenant=<slug>`.
3. A SPA chama `GET /t/<slug>/login-requests/<desafio>` para mostrar o client e `POST` no mesmo caminho com e-mail e senha. A resposta traz um `redirect_to` com um verificador de uso único.
4. A SPA navega o navegador ao `redirect_to`, abaixo do authenticator. Ele confere o cookie do pedido, consome o verificador, grava o cookie de sessão e segue.
5. Sem consentimento lembrado, o navegador vai para `CONSENT_UI_URL?consent_challenge=<desafio>&tenant=<slug>`, e o consentimento segue o mesmo padrão em `/t/<slug>/consent-requests/<desafio>`. Recusar devolve `access_denied` ao client.
6. O authenticator redireciona ao `redirect_uri` do client com o código e o `state`.

### Regras

- **Desafios, verificadores e códigos** são aleatórios de 256 bits, guardados só como hash SHA-256, como o segredo de client (ADR 0008). O pedido de autorização vive 10 minutos; o código, 1 minuto, e só serve uma vez.
- **Cookie do pedido e da sessão:** `HttpOnly`, `Secure`, `SameSite=Lax`, com `Path=/t/<slug>`. O valor é aleatório e o banco guarda só o hash. A navegação de volta exige o cookie do pedido, o que impede o CSRF de login. A sessão vive 12 horas.
- **CORS:** só nas rotas JSON de login e consentimento, só para as origens de `LOGIN_UI_URL` e `CONSENT_UI_URL`, e sem credenciais.
- **Erros do `/authorize`:** um `client_id` desconhecido ou um `redirect_uri` que não confere respondem 400 em JSON e nunca redirecionam, como manda o RFC 6749 (seção 4.1.2.1). Os demais voltam ao `redirect_uri` com `error` e `state`.
- **Permissões:** são calculadas depois do login (papéis do usuário ∩ pedidas ∩ permitidas ao client, ADR 0006). O consentimento mostra só elas, e o código as guarda. Sem nenhuma, o client recebe `invalid_scope`.
- **Consentimento lembrado** por usuário, client e API. Ele só é pedido de novo quando o client pede uma permissão que ainda não foi aprovada.
- **PKCE `S256`** obrigatório para todo client (ADR 0007). No `/token`, um client `public` se identifica só pelo `client_id`; um `confidential`, com o segredo.
- **Configuração:** `LOGIN_UI_URL` e `CONSENT_UI_URL` são globais, https ou http no loopback. Uma página por tenant fica para depois.

## Consequências

- O authenticator não tem HTML, e o frontend pode mudar sem deploy dele.
- O frontend precisa navegar o navegador ao `redirect_to` depois de cada `POST`, em vez de seguir sozinho.
- Quem tem um desafio só consegue terminar o fluxo no navegador que o começou: o verificador sem o cookie do pedido não serve.
- **O desafio é uma capacidade.** A API não tem cookie, então quem tem o desafio responde pelo usuário naquele passo. Se ele vazar e o atacante levar a vítima a abrir o `redirect_to` enquanto o pedido vale, o atacante consegue um login CSRF ou um consentimento que a vítima não deu. O frontend precisa proteger o desafio: `Referrer-Policy: no-referrer` nas páginas, nada de terceiros carregados nelas e nada de desafio em logs.
- O login não tem limite de tentativas na v1. Um limite por IP ou por conta fica para quando houver onde guardá-lo.
- `prompt`, `max_age` e o logout ficam para a stack 9, do OIDC.
