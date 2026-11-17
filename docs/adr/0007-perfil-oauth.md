# ADR 0007: perfil OAuth 2.1 e OIDC, implementado sobre primitivas criptográficas

- **Status:** aceita; o armazenamento do segredo de client foi emendado pela [ADR 0008](0008-segredo-de-client.md), e as páginas de login e consentimento, pela [ADR 0010](0010-login-e-consentimento-em-frontend-externo.md)
- **Data:** 2026-10-30

## Contexto

O OAuth 2.0 tem muitos fluxos opcionais, e vários deles hoje são desaconselhados. O authenticator precisa escolher um perfil pequeno e seguro e decidir se implementa o protocolo ou adota um framework. A escolha precisa respeitar as camadas do [`AGENTS.md`](../../AGENTS.md): domínio e aplicação não usam terceiros, e cada biblioteca fica confinada à sua tecnologia.

Requisitos obrigatórios:

1. usuários entram por navegador (aplicações web, SPAs e mobile), e aplicações entram sozinhas (máquina a máquina);
2. as APIs dos tenants validam o token localmente, só com a chave pública;
3. cada tenant é um issuer independente, com as próprias chaves;
4. tokens revogáveis e refresh tokens que não possam ser reutilizados se vazarem.

Critérios de desempate:

- compatível com as bibliotecas cliente de OIDC mais usadas;
- domínio e aplicação testáveis sem HTTP nem banco;
- poucas dependências, todas auditáveis pelo `govulncheck`.

## Opções avaliadas

| | ory/fosite | zitadel/oidc (`op`) | Implementação própria + go-jose e x/crypto |
|---|---|---|---|
| O que entrega | fluxos completos | fluxos e OIDC completos | só as primitivas (JWS, JWK, argon2) |
| Armazenamento | interfaces de storage do fosite | interface `Storage` do `op` | portas da aplicação |
| Encaixa nas camadas | não: os tipos do fosite atravessam aplicação e domínio | não: o mesmo problema | sim |
| Multitenancy por issuer | adaptável | suportado | desenhado desde o início |
| Risco | baixo no protocolo, alto no acoplamento | idem | precisa de testes e conformidade |

- **Frameworks:** economizam código, mas o domínio passaria a ser o deles, contra as regras de dependência do projeto.
- **Implementação própria:** o protocolo vira domínio e casos de uso nossos, e as bibliotecas cuidam só da criptografia. O risco é compensado por testes por camada e pela suíte de conformidade da OpenID Foundation.

## Decisão

Implementação própria do perfil abaixo, com a criptografia em bibliotecas confinadas à infraestrutura.

- **Grants:**
  - `authorization_code` com PKCE `S256` obrigatório para todo client, inclusive os confidenciais;
  - `client_credentials`;
  - `refresh_token`;
  - implicit e password ficam de fora, como no OAuth 2.1.
- **Redirect URI:** comparação exata com uma das URIs registradas, sem curingas.
- **Autenticação do client:** `client_secret_basic` e `client_secret_post` na v1, e `private_key_jwt` depois. O segredo é guardado só como hash argon2id (emendado pela [ADR 0008](0008-segredo-de-client.md): SHA-256, com rotação em período de graça).
- **Access token:**
  - JWT no perfil do RFC 9068 (`typ: at+jwt`), com vida de 10 minutos;
  - claims `iss`, `sub`, `aud`, `client_id`, `scope`, `exp`, `iat` e `jti`.
- **Refresh token:**
  - opaco, guardado como hash, com vida de 30 dias;
  - rotacionado a cada uso;
  - o reuso de um refresh já trocado revoga a família inteira.
- **OIDC Core:**
  - `id_token`, `userinfo`;
  - discovery (`/.well-known/openid-configuration`) e JWKS;
  - scopes `openid`, `profile` e `email`.
- **Introspection** (RFC 7662) e **revocation** (RFC 7009).
- **Issuer por tenant:** `https://<host>/t/<slug>`. Todos os endpoints (`/authorize`, `/token`, `/userinfo`, `/jwks.json`, `/introspect`, `/revoke`) ficam abaixo dele.
- **Chaves:**
  - um par por tenant, RS256 por padrão (o algoritmo que o OIDC exige de todo provider);
  - a chave privada fica cifrada no banco com uma chave mestra vinda do ambiente;
  - a rotação publica a chave nova no JWKS antes de usá-la e mantém a antiga até o último token assinado com ela expirar.
- **Bibliotecas** (o confinamento entra em `restrictedThirdParty` no PR que trouxer cada uma):
  - `github.com/go-jose/go-jose/v4` (JWS e JWK), só em `internal/*/infrastructure/jose`;
  - `golang.org/x/crypto/argon2`, só em `internal/*/infrastructure/argon2`;
  - o domínio vê as duas apenas pelas portas `Signer`, `KeySource` e `PasswordHasher`.
- **Fora da v1:** device code, token exchange, DPoP, PAR, registro dinâmico de clients, MFA, login social e SAML.

## Consequências

- Domínio e aplicação contêm o protocolo inteiro: as validações do `/authorize`, o PKCE, a rotação e as regras de emissão. Tudo testável com fakes.
- Cada endpoint tem testes `httptest` com os casos de erro da RFC: `invalid_grant`, `invalid_client` e `invalid_scope`, com os status certos.
- A suíte de conformidade da OpenID Foundation (perfil Basic OP) entra como verificação manual no fim do roadmap.
- A chave mestra das chaves privadas é configuração obrigatória do `cmd/api`. Perdê-la invalida todas as chaves e exige rotação geral.
- Login e consentimento precisam de páginas HTML. Elas ficam num frontend externo, que conversa com o authenticator por uma API JSON (emendado pela [ADR 0010](0010-login-e-consentimento-em-frontend-externo.md)).
