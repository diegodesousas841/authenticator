// Package identity confere o login do frontend no contexto identity, chamando
// a aplicação dele: um contexto não importa o outro direto, e só a
// infraestrutura conhece os dois lados.
package identity

import (
	"context"
	"errors"
	"fmt"

	identityapp "github.com/diegodesousas841/authenticator/internal/identity/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// Authentication é o caso de uso de identity que confere e-mail e senha.
type Authentication interface {
	Execute(ctx context.Context, in identityapp.AuthenticateUserInput) (identityapp.UserOutput, error)
}

// Authenticator implementa application.UserAuthenticator.
type Authenticator struct {
	users Authentication
}

// NewAuthenticator monta o Authenticator.
func NewAuthenticator(users Authentication) Authenticator {
	return Authenticator{users: users}
}

// Authenticate devolve o ID do usuário. A recusa do identity vira
// application.ErrInvalidCredentials, e um tenant que ele não conhece,
// application.ErrTenantNotFound.
func (a Authenticator) Authenticate(ctx context.Context, tenantID domain.TenantID, email, password string) (string, error) {
	out, err := a.users.Execute(ctx, identityapp.AuthenticateUserInput{TenantID: tenantID.String(), Email: email, Password: password})
	switch {
	case errors.Is(err, identityapp.ErrInvalidCredentials):
		return "", fmt.Errorf("%w: %w", application.ErrInvalidCredentials, err)
	case errors.Is(err, identityapp.ErrTenantNotFound):
		return "", fmt.Errorf("%w: %w", application.ErrTenantNotFound, err)
	case err != nil:
		return "", fmt.Errorf("autenticando usuário no tenant %s: %w", tenantID, err)
	}
	return out.ID, nil
}
