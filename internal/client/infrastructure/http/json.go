package http

import (
	"fmt"
	"net/http"
	"time"

	"github.com/diegodesousas841/authenticator/internal/client/application"
	"github.com/diegodesousas841/authenticator/internal/client/domain"
	"github.com/diegodesousas841/authenticator/internal/platform/httpserver"
)

var errMalformedPagination = fmt.Errorf("limit precisa ser inteiro: %w", application.ErrInvalidPagination)

// scopeJSON é uma permissão de uma API.
type scopeJSON struct {
	APIID      string `json:"api_id"`
	Permission string `json:"permission"`
}

type createClientRequest struct {
	Name          string      `json:"name"`
	Type          string      `json:"type"`
	GrantTypes    []string    `json:"grant_types"`
	RedirectURIs  []string    `json:"redirect_uris"`
	AllowedScopes []scopeJSON `json:"allowed_scopes"`
	DefaultScopes []scopeJSON `json:"default_scopes"`
}

type updateClientRequest struct {
	Name          string      `json:"name"`
	RedirectURIs  []string    `json:"redirect_uris"`
	AllowedScopes []scopeJSON `json:"allowed_scopes"`
	DefaultScopes []scopeJSON `json:"default_scopes"`
}

type rotateSecretRequest struct {
	GraceSeconds *int64 `json:"grace_seconds"`
}

// maxGraceSeconds é domain.MaxSecretGrace em segundos.
const maxGraceSeconds = int64(domain.MaxSecretGrace / time.Second)

// grace devolve grace_seconds como Duration; nil pede o período padrão. O
// limite é conferido antes da multiplicação: um valor enorme daria a volta no
// int64 e poderia cair dentro do período válido.
func (req rotateSecretRequest) grace() (*time.Duration, error) {
	if req.GraceSeconds == nil {
		return nil, nil
	}
	seconds := *req.GraceSeconds
	if seconds < 0 || seconds > maxGraceSeconds {
		return nil, fmt.Errorf("%w: %d segundos", domain.ErrInvalidSecretGrace, seconds)
	}
	grace := time.Duration(seconds) * time.Second
	return &grace, nil
}

// clientResponse não tem segredos nem hashes. O id é o client_id do OAuth.
type clientResponse struct {
	ID            string      `json:"id"`
	TenantID      string      `json:"tenant_id"`
	Name          string      `json:"name"`
	Type          string      `json:"type"`
	GrantTypes    []string    `json:"grant_types"`
	RedirectURIs  []string    `json:"redirect_uris"`
	AllowedScopes []scopeJSON `json:"allowed_scopes"`
	DefaultScopes []scopeJSON `json:"default_scopes"`
	CreatedAt     time.Time   `json:"created_at"`
	UpdatedAt     time.Time   `json:"updated_at"`
}

// withSecretResponse é o client com o segredo em texto, que só sai na
// resposta que o gerou. Um client do tipo public não tem o campo.
type withSecretResponse struct {
	clientResponse
	Secret string `json:"client_secret,omitempty"`
}

// rotateSecretResponse omite previous_secret_expires_at quando o segredo
// anterior parou de valer na hora.
type rotateSecretResponse struct {
	withSecretResponse
	PreviousSecretExpiresAt time.Time `json:"previous_secret_expires_at,omitzero"`
}

// listClientsResponse omite next na última página.
type listClientsResponse struct {
	Clients []clientResponse `json:"clients"`
	Next    string           `json:"next,omitempty"`
}

func toClientResponse(c application.ClientOutput) clientResponse {
	return clientResponse{
		ID: c.ID, TenantID: c.TenantID, Name: c.Name, Type: c.Type,
		GrantTypes: c.GrantTypes, RedirectURIs: c.RedirectURIs,
		AllowedScopes: toScopesJSON(c.AllowedScopes), DefaultScopes: toScopesJSON(c.DefaultScopes),
		CreatedAt: c.CreatedAt, UpdatedAt: c.UpdatedAt,
	}
}

// toScopesJSON devolve sempre uma lista: um client sem scopes responde [].
func toScopesJSON(scopes []application.ScopeOutput) []scopeJSON {
	out := make([]scopeJSON, 0, len(scopes))
	for _, scope := range scopes {
		out = append(out, scopeJSON{APIID: scope.APIID, Permission: scope.Permission})
	}
	return out
}

func toScopeInputs(scopes []scopeJSON) []application.ScopeInput {
	var in []application.ScopeInput
	for _, scope := range scopes {
		in = append(in, application.ScopeInput{APIID: scope.APIID, Permission: scope.Permission})
	}
	return in
}

// errorStatuses lista os erros com status diferente de 400, o padrão.
var errorStatuses = []httpserver.ErrorStatus{
	{Err: application.ErrTenantNotFound, Status: http.StatusNotFound},
	{Err: application.ErrClientNotFound, Status: http.StatusNotFound},
	{Err: application.ErrClientConflict, Status: http.StatusConflict},
	// Um client do tipo public não tem segredo para rotacionar.
	{Err: domain.ErrPublicClientSecret, Status: http.StatusConflict},
}
