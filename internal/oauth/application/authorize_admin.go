package application

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

const (
	// AdminPermission é a permissão da API admin no tenant de sistema (veja
	// ADR 0011), no formato resource:action da ADR 0006. Na v1, ela dá acesso
	// a toda a administração.
	AdminPermission = "admin:manage"
	// DefaultAdminTenantSlug é o tenant de sistema quando a configuração não
	// diz outro. O cmd/api e o cmd/admin precisam usar o mesmo.
	DefaultAdminTenantSlug = "system"
	// DefaultAdminAudience é a API admin quando a configuração não diz outra.
	DefaultAdminAudience = "https://authenticator/admin"
)

// AdminAccessInput é o access token de quem chama a API admin.
type AdminAccessInput struct {
	AccessToken string
}

// AdminAccessOutput é quem chama: o sub e o client do token.
type AdminAccessOutput struct {
	Subject  string
	ClientID string
}

// AuthorizeAdminDeps são as portas e a configuração do AuthorizeAdmin.
type AuthorizeAdminDeps struct {
	Tenants    TenantResolver
	Keys       KeySource
	Verifier   Verifier
	Policy     domain.RotationPolicy
	Clock      Clock
	IssuerBase domain.IssuerBase
	// Slug é o tenant de sistema, e Audience, a API admin dentro dele.
	Slug     string
	Audience string
}

// AuthorizeAdmin confere o token de quem chama a API admin (veja ADR 0011).
type AuthorizeAdmin struct {
	deps AuthorizeAdminDeps
}

// NewAuthorizeAdmin monta o caso de uso.
func NewAuthorizeAdmin(deps AuthorizeAdminDeps) *AuthorizeAdmin {
	return &AuthorizeAdmin{deps: deps}
}

// Execute aceita um access token ativo do tenant de sistema, da API admin e
// com a permissão admin. Devolve ErrInvalidToken para um token ausente, que não
// confere, de outra API, ou se o tenant de sistema não existe, e
// ErrInsufficientScope para um token sem a permissão, embrulhados.
func (uc *AuthorizeAdmin) Execute(ctx context.Context, in AdminAccessInput) (AdminAccessOutput, error) {
	if in.AccessToken == "" {
		return AdminAccessOutput{}, fmt.Errorf("%w: sem access token", ErrInvalidToken)
	}
	tenant, err := uc.deps.Tenants.Resolve(ctx, uc.deps.Slug)
	switch {
	case errors.Is(err, ErrTenantNotFound):
		return AdminAccessOutput{}, fmt.Errorf("%w: sem o tenant de sistema %q: %w", ErrInvalidToken, uc.deps.Slug, err)
	case err != nil:
		return AdminAccessOutput{}, fmt.Errorf("lendo o tenant de sistema %q: %w", uc.deps.Slug, err)
	}
	verifier := accessTokenVerifier{keys: uc.deps.Keys, verifier: uc.deps.Verifier, policy: uc.deps.Policy}
	claims, active, err := verifier.verify(ctx, tenant.ID, uc.deps.IssuerBase.ForTenant(tenant.Slug), in.AccessToken, uc.deps.Clock.Now())
	switch {
	case err != nil:
		return AdminAccessOutput{}, err
	case !active:
		return AdminAccessOutput{}, fmt.Errorf("%w: access token inativo para a administração", ErrInvalidToken)
	case claims.Audience != uc.deps.Audience:
		return AdminAccessOutput{}, fmt.Errorf("%w: token %s é de %s, não da API admin", ErrInvalidToken, claims.ID, claims.Audience)
	}
	scope, err := domain.ParseScope(claims.Scope)
	if err != nil {
		return AdminAccessOutput{}, fmt.Errorf("%w: scope do token malformado", ErrInvalidToken)
	}
	if !slices.Contains(scope.Tokens(), AdminPermission) {
		return AdminAccessOutput{}, fmt.Errorf("%w: token %s sem a permissão %s", ErrInsufficientScope, claims.ID, AdminPermission)
	}
	return AdminAccessOutput{Subject: claims.Subject, ClientID: claims.ClientID}, nil
}
