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

// discoveryResponse são os metadados do OpenID Connect Discovery 1.0.
type discoveryResponse struct {
	Issuer  string `json:"issuer"`
	JWKSURI string `json:"jwks_uri"`
}

// errorStatuses são os erros de negócio que não respondem 400.
var errorStatuses = []httpserver.ErrorStatus{
	{Err: application.ErrTenantNotFound, Status: http.StatusNotFound},
	{Err: domain.ErrKeyRotationPending, Status: http.StatusConflict},
	{Err: application.ErrKeyRotationConflict, Status: http.StatusConflict},
}
