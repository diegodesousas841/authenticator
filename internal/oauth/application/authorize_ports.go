package application

import (
	"context"
	"net/url"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

const (
	// ErrLoginSessionNotFound indica um cookie de sessão que não é de nenhuma
	// sessão do tenant. Não chega à API: o navegador só passa pelo login.
	ErrLoginSessionNotFound domain.Error = "login_session_not_found"
	// ErrConsentNotFound indica um usuário que ainda não aprovou nada para o
	// client na API. Não chega à API: o consentimento é pedido.
	ErrConsentNotFound domain.Error = "consent_not_found"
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

// UserPermissionsRequest pede as permissões de um usuário pelo client, na API
// do Audience.
type UserPermissionsRequest struct {
	TenantID  domain.TenantID
	Audience  domain.Resource
	UserID    string
	Requested domain.Scope
	Defaults  []ClientScope
	Allowed   []ClientScope
}

// UserPermissionResolver calcula as permissões efetivas de um usuário no
// contexto access (veja ADR 0006).
type UserPermissionResolver interface {
	// ResolveForUser devolve as permissões dos papéis do usuário limitadas ao
	// pedido, ou ao padrão do client se o pedido vier vazio, e aos scopes
	// permitidos ao client. Devolve domain.ErrInvalidTarget se o audience não
	// é uma API do tenant.
	ResolveForUser(ctx context.Context, req UserPermissionsRequest) (domain.Scope, error)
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
	// Update grava req por cima do pedido com o mesmo ID, desde que o gravado
	// ainda esteja no passo expected. Devolve
	// domain.ErrAuthorizationRequestNotFound se ele mudou de passo, como
	// quando duas abas usam o mesmo verificador.
	Update(ctx context.Context, req domain.AuthorizationRequest, expected domain.AuthorizationStage) error
	// Complete apaga o pedido que terminou, desde que ainda esteja no passo
	// expected. Devolve domain.ErrAuthorizationRequestNotFound se não está.
	Complete(ctx context.Context, tenantID domain.TenantID, id domain.RequestID, expected domain.AuthorizationStage) error
}

// SessionFinder lê sessões de login.
type SessionFinder interface {
	// Find devolve a sessão do cookie de hash hash. Devolve
	// ErrLoginSessionNotFound se não há.
	Find(ctx context.Context, tenantID domain.TenantID, hash domain.TokenHash) (domain.LoginSession, error)
}

// ConsentFinder lê consentimentos.
type ConsentFinder interface {
	// Find devolve o consentimento do usuário ao client na API. Devolve
	// ErrConsentNotFound se não há.
	Find(ctx context.Context, tenantID domain.TenantID, userID, clientID string, resource domain.Resource) (domain.Consent, error)
}

// CodeCreator grava códigos de autorização.
type CodeCreator interface {
	Create(ctx context.Context, code domain.AuthorizationCode) error
}

// FrontendURLs são as páginas de login e consentimento do frontend externo
// (veja ADR 0010).
type FrontendURLs struct {
	Login   *url.URL
	Consent *url.URL
}
