package http

import (
	"net/http"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
)

const (
	// revokePath é o revocation endpoint do issuer (RFC 7009).
	revokePath = "/revoke"
	// introspectPath é o introspection endpoint do issuer (RFC 7662).
	introspectPath = "/introspect"
)

// introspectAuthMethods são as formas de autenticar o client no /introspect:
// só os confidential, com segredo.
var introspectAuthMethods = []string{"client_secret_basic", "client_secret_post"}

// introspectionResponse é a resposta do /introspect (RFC 7662, seção 2.2). Um
// token inativo leva só o active.
type introspectionResponse struct {
	Active    bool   `json:"active"`
	TokenType string `json:"token_type,omitempty"`
	Scope     string `json:"scope,omitempty"`
	ClientID  string `json:"client_id,omitempty"`
	Subject   string `json:"sub,omitempty"`
	Audience  string `json:"aud,omitempty"`
	Issuer    string `json:"iss,omitempty"`
	TokenID   string `json:"jti,omitempty"`
	IssuedAt  int64  `json:"iat,omitempty"`
	ExpiresAt int64  `json:"exp,omitempty"`
}

func toIntrospectionResponse(out application.IntrospectTokenOutput) introspectionResponse {
	if !out.Active {
		return introspectionResponse{}
	}
	return introspectionResponse{
		Active: true, TokenType: out.TokenType, Scope: out.Scope, ClientID: out.ClientID, Subject: out.Subject,
		Audience: out.Audience, Issuer: out.Issuer, TokenID: out.TokenID, IssuedAt: out.IssuedAt.Unix(), ExpiresAt: out.ExpiresAt.Unix(),
	}
}

// Revoke atende POST /revoke: 200 sem corpo quando o token foi revogado ou não
// há o que revogar, ou o erro do RFC 7009. O token_type_hint é ignorado.
func (h *Handlers) Revoke(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	form, err := readTokenForm(w, r)
	if err != nil {
		h.respond.Error(w, r, err)
		return
	}
	credentials, err := readCredentials(r, form)
	if err != nil {
		h.tokenError(w, r, err, credentials)
		return
	}
	_, err = h.uc.RevokeToken.Execute(r.Context(), application.RevokeTokenInput{
		Slug: r.PathValue("slug"), Credentials: credentials.ClientCredentials, Token: form.Get("token"),
	})
	if err != nil {
		h.tokenError(w, r, err, credentials)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// Introspect atende POST /introspect: 200 com a descrição do token, ou o erro.
// O token_type_hint é ignorado.
func (h *Handlers) Introspect(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	form, err := readTokenForm(w, r)
	if err != nil {
		h.respond.Error(w, r, err)
		return
	}
	credentials, err := readCredentials(r, form)
	if err != nil {
		h.tokenError(w, r, err, credentials)
		return
	}
	out, err := h.uc.IntrospectToken.Execute(r.Context(), application.IntrospectTokenInput{
		Slug: r.PathValue("slug"), Credentials: credentials.ClientCredentials, Token: form.Get("token"),
	})
	if err != nil {
		h.tokenError(w, r, err, credentials)
		return
	}
	h.respond.JSON(w, r, http.StatusOK, toIntrospectionResponse(out))
}
