# ADR 0006: permissões em RBAC por tenant

- **Status:** proposta
- **Data:** 2026-10-30

## Contexto

Os tenants protegem as próprias APIs com os tokens do authenticator. Eles precisam dizer o que cada usuário e cada aplicação (client) pode fazer, e as APIs precisam decidir lendo só o token, sem consultar o authenticator a cada requisição.

Requisitos obrigatórios:

1. permissões definidas por cada tenant, sem código novo no authenticator;
2. o mesmo modelo para usuários (`authorization_code`) e para clients (`client_credentials`);
3. o resultado cabe no access token, como scopes padrão do OAuth;
4. um client nunca recebe mais do que lhe foi permitido, mesmo que o usuário tenha mais.

Critérios de desempate:

- simples de explicar a quem integra uma API;
- avaliação barata na emissão do token;
- espaço para crescer sem quebrar tokens já emitidos.

## Opções avaliadas

| | Só scopes por client | RBAC por tenant | RBAC + ReBAC (estilo Zanzibar) |
|---|---|---|---|
| Permissão por usuário | não | sim, por papel | sim, por papel e por objeto |
| Cabe no token | sim | sim | não: exige consulta em runtime |
| Custo de implementar | baixo | médio | alto (grafo de relações, consistência, API de checagem) |
| Decisão "pode editar o documento 42" | não | não | sim |

- **Só scopes:** não diferencia dois usuários do mesmo client.
- **RBAC:** cobre "quem pode fazer o quê em qual API" e cabe no token.
- **ReBAC:** resolve permissões por objeto, mas isso é outro produto. Pode vir depois, ao lado, sem mudar o token.

## Decisão

RBAC por tenant.

- **API (resource server):** o tenant registra cada API que protege, com um identificador que vira o `aud` do token, por exemplo `https://billing.acme.com`.
- **Permissão:**
  - `resource:action`, por exemplo `invoices:read`, declarada dentro de uma API;
  - o nome segue `^[a-z][a-z0-9_-]*:[a-z][a-z0-9_-]*$`;
  - é única por API.
- **Papel:** um conjunto nomeado de permissões, de uma ou mais APIs do mesmo tenant.
- **Atribuição:** um papel é atribuído a um usuário ou a um client. Não há hierarquia de papéis nem grupos na v1.
- **Permissões efetivas no token:**
  - `authorization_code`: permissões dos papéis do usuário ∩ scopes pedidos ∩ scopes permitidos ao client;
  - `client_credentials`: permissões dos papéis do client ∩ scopes pedidos;
  - sem scope pedido, vale o conjunto padrão configurado no client;
  - o claim `scope` leva as permissões efetivas da API do `aud`, separadas por espaço;
  - scopes do OIDC (`openid`, `profile`, `email`) são tratados à parte e não são permissões.
- **Permissões do próprio authenticator:** a API de administração é só mais uma API, registrada num tenant de sistema, com permissões como `users:write` e `clients:write`. O authenticator protege a si mesmo com o próprio modelo.

## Consequências

- O cálculo das permissões efetivas é uma função pura de domínio, testada sem banco.
- Mudar um papel só vale no próximo token. Por isso o access token tem vida curta (ADR 0007).
- Um usuário com muitos papéis gera um token grande. O `scope` só leva as permissões da API do `aud`, o que limita o tamanho.
- Permissão por objeto ("este documento") fica com a API do tenant. Se o authenticator precisar oferecer isso, entra como ReBAC num ADR próprio, sem mudar este modelo.
