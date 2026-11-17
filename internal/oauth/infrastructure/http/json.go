package http

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
	"github.com/diegodesousas841/authenticator/internal/platform/httpserver"
)

// keyResponse é uma chave como a administração a vê: nunca leva material de
// chave, nem o público, que fica no JWKS.
type keyResponse struct {
	ID          string    `json:"id"`
	Algorithm   string    `json:"algorithm"`
	State       string    `json:"state"`
	CreatedAt   time.Time `json:"created_at"`
	ActivatesAt time.Time `json:"activates_at"`
}

type listKeysResponse struct {
	Keys []keyResponse `json:"keys"`
}

func toKeyResponse(key application.KeyOutput) keyResponse {
	return keyResponse{ID: key.ID, Algorithm: key.Algorithm, State: key.State, CreatedAt: key.CreatedAt, ActivatesAt: key.ActivatesAt}
}

// jwksResponse é o JWK Set do RFC 7517. Cada chave já vem em JSON da
// infraestrutura que a gerou.
type jwksResponse struct {
	Keys []json.RawMessage `json:"keys"`
}

// discoveryResponse são os metadados do OpenID Connect Discovery 1.0 e do RFC
// 8414.
type discoveryResponse struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	JWKSURI                           string   `json:"jwks_uri"`
	UserinfoEndpoint                  string   `json:"userinfo_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	ResponseTypesSupported            []string `json:"response_types_supported"`
	GrantTypesSupported               []string `json:"grant_types_supported"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
	// RevocationEndpoint e IntrospectionEndpoint são os do RFC 8414.
	RevocationEndpoint                string   `json:"revocation_endpoint"`
	RevocationAuthMethodsSupported    []string `json:"revocation_endpoint_auth_methods_supported"`
	IntrospectionEndpoint             string   `json:"introspection_endpoint"`
	IntrospectionAuthMethodsSupported []string `json:"introspection_endpoint_auth_methods_supported"`
	// Os campos do OIDC Discovery que o OIDC Core exige.
	ScopesSupported                  []string `json:"scopes_supported"`
	SubjectTypesSupported            []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported []string `json:"id_token_signing_alg_values_supported"`
	ClaimsSupported                  []string `json:"claims_supported"`
	CodeChallengeMethodsSupported    []string `json:"code_challenge_methods_supported"`
	// AuthorizationResponseISSParameter anuncia o iss na volta ao client (RFC
	// 9207).
	AuthorizationResponseISSParameter bool `json:"authorization_response_iss_parameter_supported"`
}

// tokenResponse é a resposta de sucesso do /token (RFC 6749, seção 5.1).
type tokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int64  `json:"expires_in"`
	Scope       string `json:"scope"`
	// RefreshToken só vem no token do usuário de um client com o grant
	// refresh_token.
	RefreshToken string `json:"refresh_token,omitempty"`
	// IDToken só vem num token com openid.
	IDToken string `json:"id_token,omitempty"`
}

func toTokenResponse(out application.TokenOutput) tokenResponse {
	return tokenResponse{
		AccessToken:  out.AccessToken,
		TokenType:    out.TokenType,
		ExpiresIn:    int64(out.ExpiresIn.Seconds()),
		Scope:        out.Scope,
		RefreshToken: out.RefreshToken,
		IDToken:      out.IDToken,
	}
}

// errorStatuses são os erros de negócio que não respondem 400.
var errorStatuses = []httpserver.ErrorStatus{
	{Err: application.ErrTenantNotFound, Status: http.StatusNotFound},
	{Err: domain.ErrKeyRotationPending, Status: http.StatusConflict},
	{Err: application.ErrKeyRotationConflict, Status: http.StatusConflict},
	{Err: application.ErrInvalidClient, Status: http.StatusUnauthorized},
	{Err: application.ErrSigningKeyNotFound, Status: http.StatusServiceUnavailable},
	{Err: application.ErrInvalidToken, Status: http.StatusUnauthorized},
	{Err: application.ErrInsufficientScope, Status: http.StatusForbidden},
}

// browserErrorStatuses são os erros das rotas que o navegador visita e da API
// do frontend que não respondem 400.
var browserErrorStatuses = []httpserver.ErrorStatus{
	{Err: application.ErrTenantNotFound, Status: http.StatusNotFound},
	{Err: application.ErrInvalidCredentials, Status: http.StatusUnauthorized},
	{Err: domain.ErrAuthorizationRequestNotFound, Status: http.StatusNotFound},
	{Err: domain.ErrAuthorizationRequestExpired, Status: http.StatusGone},
}
