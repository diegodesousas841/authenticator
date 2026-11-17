package http

import (
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
)

// IssuerPrefix é onde o cmd/api monta as rotas de IssuerRoutes: o caminho do
// issuer de cada tenant (veja ADR 0007). O {slug} vem do ponto de montagem, e
// os handlers o leem com r.PathValue.
const IssuerPrefix = "/t/{slug}"

const (
	// jwksPath é o JWKS do issuer, que o discovery anuncia como jwks_uri.
	jwksPath = "/jwks.json"
	// discoveryPath é o discovery do OIDC, relativo ao issuer.
	discoveryPath = "/.well-known/openid-configuration"
	// tokenPath é o token endpoint do issuer.
	tokenPath = "/token"
)

// JWKSMaxAge é quanto quem valida tokens pode guardar o JWKS e o discovery em
// cache. O prazo de ativação de uma chave nova precisa ser maior, para que ela
// já esteja nos caches quando começar a assinar.
const JWKSMaxAge = 5 * time.Minute

// IssuerRoutes devolve as rotas públicas do issuer, relativas a IssuerPrefix.
// frontendOrigins são as origens do frontend de login e consentimento, as
// únicas que o CORS da API JSON dele libera.
func IssuerRoutes(h *Handlers, frontendOrigins ...string) http.Handler {
	r := chi.NewRouter()
	r.Get(jwksPath, h.JWKS)
	r.Get(discoveryPath, h.Discovery)
	r.Post(tokenPath, h.Token)
	r.Post(revokePath, h.Revoke)
	r.Post(introspectPath, h.Introspect)
	r.Get(userinfoPath, h.UserInfo)
	r.Post(userinfoPath, h.UserInfo)
	r.Get(authorizePath, h.Authorize)
	r.Get(resumePath, h.Resume)

	frontend := r.With(allowFrontend(frontendOrigins))
	frontend.Options(loginRequestPath, preflight)
	frontend.Get(loginRequestPath, h.LoginRequest)
	frontend.Post(loginRequestPath, h.AcceptLogin)
	frontend.Options(consentRequestPath, preflight)
	frontend.Get(consentRequestPath, h.ConsentRequest)
	frontend.Post(consentRequestPath, h.AnswerConsent)
	return r
}
