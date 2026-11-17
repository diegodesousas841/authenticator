package http

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
	"github.com/diegodesousas841/authenticator/internal/platform/httpserver"
)

// UseCase é um caso de uso da aplicação, visto pelo handler que o chama.
type UseCase[I, O any] interface {
	Execute(ctx context.Context, in I) (O, error)
}

// UseCases são os casos de uso que os handlers chamam.
type UseCases struct {
	RotateKey     UseCase[application.RotateKeyInput, application.KeyOutput]
	ListKeys      UseCase[application.ListKeysInput, []application.KeyOutput]
	PublishedKeys UseCase[application.PublishedKeysInput, application.PublishedKeysOutput]
	ResolveIssuer UseCase[application.ResolveIssuerInput, application.ResolveIssuerOutput]
	// IssueClientCredentialsToken, RedeemAuthorizationCode e
	// RefreshAccessToken atendem o /token de cada grant.
	IssueClientCredentialsToken UseCase[application.ClientCredentialsInput, application.TokenOutput]
	RedeemAuthorizationCode     UseCase[application.AuthorizationCodeInput, application.TokenOutput]
	RefreshAccessToken          UseCase[application.RefreshTokenInput, application.TokenOutput]
	// RevokeToken e IntrospectToken atendem o /revoke e o /introspect.
	RevokeToken     UseCase[application.RevokeTokenInput, application.RevokeTokenOutput]
	IntrospectToken UseCase[application.IntrospectTokenInput, application.IntrospectTokenOutput]
	// UserInfo atende o /userinfo.
	UserInfo UseCase[application.UserInfoInput, application.UserInfoOutput]
	// Authorize e Resume atendem o /authorize e a volta do navegador.
	Authorize UseCase[application.AuthorizeInput, application.AuthorizeOutput]
	Resume    UseCase[application.ResumeInput, application.AuthorizeOutput]
	// Interaction atende a API JSON do frontend de login e consentimento.
	Interaction Interactions
}

// claimsSupported são os claims do id_token e do /userinfo.
var claimsSupported = []string{"iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "name", "updated_at", "email", "email_verified"}

// Handlers atende as rotas de AdminRoutes e de IssuerRoutes.
type Handlers struct {
	respond *httpserver.Responder
	// browser responde os erros das rotas que o navegador visita e da API do
	// frontend, em que um client desconhecido é 400, não o 401 do /token.
	browser *httpserver.Responder
	uc      UseCases
}

// NewHandlers monta os handlers. logger registra os erros internos, que não
// vão para o cliente.
func NewHandlers(logger *slog.Logger, uc UseCases) *Handlers {
	return &Handlers{
		respond: httpserver.NewResponder(logger, "oauth", errorStatuses...),
		browser: httpserver.NewResponder(logger, "oauth", browserErrorStatuses...),
		uc:      uc,
	}
}

// RotateKey atende POST /, sem corpo: 201 com a chave nova, que só assina
// depois do prazo de ativação, a não ser que seja a primeira do tenant.
func (h *Handlers) RotateKey(w http.ResponseWriter, r *http.Request) {
	out, err := h.uc.RotateKey.Execute(r.Context(), application.RotateKeyInput{TenantID: r.PathValue("tenantID")})
	if err != nil {
		h.respond.Error(w, r, err)
		return
	}
	h.respond.JSON(w, r, http.StatusCreated, toKeyResponse(out))
}

// ListKeys atende GET /: 200 com as chaves do tenant em ordem de ativação.
func (h *Handlers) ListKeys(w http.ResponseWriter, r *http.Request) {
	out, err := h.uc.ListKeys.Execute(r.Context(), application.ListKeysInput{TenantID: r.PathValue("tenantID")})
	if err != nil {
		h.respond.Error(w, r, err)
		return
	}
	keys := make([]keyResponse, 0, len(out))
	for _, key := range out {
		keys = append(keys, toKeyResponse(key))
	}
	h.respond.JSON(w, r, http.StatusOK, listKeysResponse{Keys: keys})
}

// JWKS atende GET /jwks.json: 200 com as chaves públicas que validam os tokens
// do issuer, que quem valida pode guardar por JWKSMaxAge.
func (h *Handlers) JWKS(w http.ResponseWriter, r *http.Request) {
	out, err := h.uc.PublishedKeys.Execute(r.Context(), application.PublishedKeysInput{Slug: r.PathValue("slug")})
	if err != nil {
		h.respond.Error(w, r, err)
		return
	}
	keys := make([]json.RawMessage, 0, len(out.Keys))
	for _, key := range out.Keys {
		keys = append(keys, key)
	}
	setCacheable(w)
	h.respond.JSON(w, r, http.StatusOK, jwksResponse{Keys: keys})
}

// Discovery atende GET /.well-known/openid-configuration: 200 com o issuer e os
// endpoints que ele já serve. Cada stack do roadmap acrescenta os seus.
func (h *Handlers) Discovery(w http.ResponseWriter, r *http.Request) {
	out, err := h.uc.ResolveIssuer.Execute(r.Context(), application.ResolveIssuerInput{Slug: r.PathValue("slug")})
	if err != nil {
		h.respond.Error(w, r, err)
		return
	}
	setCacheable(w)
	h.respond.JSON(w, r, http.StatusOK, discoveryResponse{
		Issuer:                 out.Issuer,
		AuthorizationEndpoint:  out.Issuer + authorizePath,
		JWKSURI:                out.Issuer + jwksPath,
		UserinfoEndpoint:       out.Issuer + userinfoPath,
		TokenEndpoint:          out.Issuer + tokenPath,
		ResponseTypesSupported: []string{"code"},
		GrantTypesSupported: []string{
			string(domain.GrantAuthorizationCode), string(domain.GrantClientCredentials), string(domain.GrantRefreshToken),
		},
		TokenEndpointAuthMethodsSupported: tokenAuthMethods,
		RevocationEndpoint:                out.Issuer + revokePath,
		RevocationAuthMethodsSupported:    tokenAuthMethods,
		IntrospectionEndpoint:             out.Issuer + introspectPath,
		IntrospectionAuthMethodsSupported: introspectAuthMethods,
		ScopesSupported:                   []string{domain.ScopeOpenID, "profile", "email"},
		SubjectTypesSupported:             []string{"public"},
		IDTokenSigningAlgValuesSupported:  []string{string(domain.AlgorithmRS256)},
		ClaimsSupported:                   claimsSupported,
		CodeChallengeMethodsSupported:     []string{"S256"},
		AuthorizationResponseISSParameter: true,
	})
}

// setCacheable deixa a resposta pública em cache por JWKSMaxAge. Só as
// respostas de sucesso o chamam: um erro não fica em cache.
func setCacheable(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "public, max-age="+strconv.Itoa(int(JWKSMaxAge.Seconds())))
}
