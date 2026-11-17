package application

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

const (
	// ErrInvalidToken indica um access token ausente, que não confere, venceu
	// ou é de um usuário que não existe mais (RFC 6750, seção 3.1).
	ErrInvalidToken domain.Error = "invalid_token"
	// ErrInsufficientScope indica um access token sem openid (RFC 6750, seção
	// 3.1).
	ErrInsufficientScope domain.Error = "insufficient_scope"
)

// ErrProfileNotFound indica um usuário que não existe no tenant. Não chega à
// API: o token só é inválido.
var ErrProfileNotFound = errors.New("usuário do token não encontrado")

// UserProfile é o perfil do usuário no contexto identity.
type UserProfile struct {
	Name      string
	Email     string
	UpdatedAt time.Time
}

// UserProfiles lê perfis de usuário no contexto identity.
type UserProfiles interface {
	// Find devolve o perfil do usuário. Devolve ErrProfileNotFound se ele não
	// existe.
	Find(ctx context.Context, tenantID domain.TenantID, userID string) (UserProfile, error)
}

// UserInfoInput é a chamada ao /userinfo com o access token.
type UserInfoInput struct {
	Slug        string
	AccessToken string
}

// ProfileClaims são os claims do scope profile.
type ProfileClaims struct {
	Name      string
	UpdatedAt time.Time
}

// EmailClaims são os claims do scope email. Verified é sempre false até
// existir a verificação de e-mail.
type EmailClaims struct {
	Email    string
	Verified bool
}

// UserInfoOutput são os claims do usuário que o token permite ver (OIDC Core,
// seção 5.3.2). Profile e Email são nil sem o scope de cada um.
type UserInfoOutput struct {
	Subject string
	Profile *ProfileClaims
	Email   *EmailClaims
}

// UserInfoDeps são as portas do UserInfo.
type UserInfoDeps struct {
	Tenants    TenantResolver
	Keys       KeySource
	Verifier   Verifier
	Policy     domain.RotationPolicy
	Profiles   UserProfiles
	Clock      Clock
	IssuerBase domain.IssuerBase
}

// UserInfo devolve os claims do usuário do access token.
type UserInfo struct {
	deps UserInfoDeps
}

// NewUserInfo monta o caso de uso.
func NewUserInfo(deps UserInfoDeps) *UserInfo {
	return &UserInfo{deps: deps}
}

// Execute confere o access token, que vale para o /userinfo seja qual for o
// aud, desde que leve openid, e devolve os claims dos scopes dele. Devolve
// ErrTenantNotFound, ErrInvalidToken ou ErrInsufficientScope, embrulhados.
func (uc *UserInfo) Execute(ctx context.Context, in UserInfoInput) (UserInfoOutput, error) {
	tenant, err := uc.deps.Tenants.Resolve(ctx, in.Slug)
	if err != nil {
		return UserInfoOutput{}, fmt.Errorf("lendo userinfo no tenant %q: %w", in.Slug, err)
	}
	if in.AccessToken == "" {
		return UserInfoOutput{}, fmt.Errorf("%w: sem access token", ErrInvalidToken)
	}
	verifier := accessTokenVerifier{keys: uc.deps.Keys, verifier: uc.deps.Verifier, policy: uc.deps.Policy}
	claims, active, err := verifier.verify(ctx, tenant.ID, uc.deps.IssuerBase.ForTenant(tenant.Slug), in.AccessToken, uc.deps.Clock.Now())
	switch {
	case err != nil:
		return UserInfoOutput{}, err
	case !active:
		return UserInfoOutput{}, fmt.Errorf("%w: access token inativo", ErrInvalidToken)
	}
	scope, err := domain.ParseScope(claims.Scope)
	if err != nil {
		return UserInfoOutput{}, fmt.Errorf("%w: scope do token malformado", ErrInvalidToken)
	}
	if !scope.HasOpenID() {
		return UserInfoOutput{}, fmt.Errorf("%w: token %s sem openid", ErrInsufficientScope, claims.ID)
	}

	profile, err := uc.deps.Profiles.Find(ctx, tenant.ID, claims.Subject)
	switch {
	case errors.Is(err, ErrProfileNotFound):
		return UserInfoOutput{}, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	case err != nil:
		return UserInfoOutput{}, fmt.Errorf("lendo o perfil de %s: %w", claims.Subject, err)
	}
	out := UserInfoOutput{Subject: claims.Subject}
	identity := scope.Identity()
	for _, token := range identity.Tokens() {
		switch token {
		case "profile":
			out.Profile = &ProfileClaims{Name: profile.Name, UpdatedAt: profile.UpdatedAt}
		case "email":
			out.Email = &EmailClaims{Email: profile.Email}
		}
	}
	return out, nil
}
