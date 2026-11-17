package identity

import (
	"context"
	"errors"
	"fmt"

	identityapp "github.com/diegodesousas841/authenticator/internal/identity/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// UserLookup é o caso de uso de identity que lê um usuário pelo ID.
type UserLookup interface {
	Execute(ctx context.Context, in identityapp.GetUserInput) (identityapp.UserOutput, error)
}

// Profiles implementa application.UserProfiles.
type Profiles struct {
	users UserLookup
}

// NewProfiles monta o Profiles.
func NewProfiles(users UserLookup) Profiles {
	return Profiles{users: users}
}

// Find devolve o perfil do usuário. Um usuário ou tenant que o identity não
// conhece vira application.ErrProfileNotFound: para o /userinfo, o token só é
// inválido.
func (p Profiles) Find(ctx context.Context, tenantID domain.TenantID, userID string) (application.UserProfile, error) {
	out, err := p.users.Execute(ctx, identityapp.GetUserInput{TenantID: tenantID.String(), ID: userID})
	switch {
	case errors.Is(err, identityapp.ErrUserNotFound), errors.Is(err, identityapp.ErrTenantNotFound):
		return application.UserProfile{}, fmt.Errorf("%w: %w", application.ErrProfileNotFound, err)
	case err != nil:
		return application.UserProfile{}, fmt.Errorf("lendo o perfil de %s no tenant %s: %w", userID, tenantID, err)
	}
	return application.UserProfile{Name: out.Name, Email: out.Email, UpdatedAt: out.UpdatedAt}, nil
}
