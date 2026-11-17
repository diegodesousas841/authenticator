package application

import (
	"context"
	"net/url"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// ClientTypePublic é o tipo do client que não guarda segredo: SPAs e apps
// nativos.
const ClientTypePublic = "public"

// ClientInfo é o client como o /authorize o vê.
type ClientInfo struct {
	ID           string
	Name         string
	Type         string
	GrantTypes   []string
	RedirectURIs []string
	// AllowedScopes limita as permissões do usuário, e DefaultScopes valem
	// quando o pedido não traz scope.
	AllowedScopes []ClientScope
	DefaultScopes []ClientScope
}

// ClientDirectory lê os clients no contexto client.
type ClientDirectory interface {
	// Find devolve o client do tenant. Devolve ErrInvalidClient se ele não
	// existe.
	Find(ctx context.Context, tenantID domain.TenantID, clientID string) (ClientInfo, error)
}

// OpaqueTokenGenerator gera os tokens opacos: desafios, verificadores, cookies
// e códigos.
type OpaqueTokenGenerator interface {
	NewOpaqueToken() (domain.OpaqueToken, error)
}

// RequestIDGenerator gera IDs novos de pedido de autorização.
type RequestIDGenerator interface {
	NewRequestID() (domain.RequestID, error)
}

// RequestSaver grava pedidos de autorização.
type RequestSaver interface {
	// Create grava um pedido novo.
	Create(ctx context.Context, req domain.AuthorizationRequest) error
}

// FrontendURLs são as páginas de login e consentimento do frontend externo
// (veja ADR 0010).
type FrontendURLs struct {
	Login   *url.URL
	Consent *url.URL
}
