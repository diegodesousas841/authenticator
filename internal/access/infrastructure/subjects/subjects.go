// Package subjects confere usuários e clients para o contexto access, chamando
// a aplicação de identity e de client: um contexto não importa o outro direto,
// e só a infraestrutura conhece os dois lados.
package subjects

import (
	"context"
	"errors"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/access/domain"
	clientapp "github.com/diegodesousas841/authenticator/internal/client/application"
	identityapp "github.com/diegodesousas841/authenticator/internal/identity/application"
)

// UserFinder é o caso de uso de identity que lê um usuário.
type UserFinder interface {
	Execute(ctx context.Context, in identityapp.GetUserInput) (identityapp.UserOutput, error)
}

// ClientFinder é o caso de uso de client que lê um client.
type ClientFinder interface {
	Execute(ctx context.Context, in clientapp.GetClientInput) (clientapp.ClientOutput, error)
}

// Checker implementa application.SubjectChecker.
type Checker struct {
	users   UserFinder
	clients ClientFinder
}

// NewChecker monta o Checker.
func NewChecker(users UserFinder, clients ClientFinder) Checker {
	return Checker{users: users, clients: clients}
}

// Exists diz se o usuário ou client existe no tenant.
func (c Checker) Exists(ctx context.Context, tenantID domain.TenantID, subject domain.Subject) (bool, error) {
	if subject.Type == domain.SubjectClient {
		_, err := c.clients.Execute(ctx, clientapp.GetClientInput{TenantID: tenantID.String(), ID: subject.ID.String()})
		return found(err, clientapp.ErrClientNotFound)
	}
	_, err := c.users.Execute(ctx, identityapp.GetUserInput{TenantID: tenantID.String(), ID: subject.ID.String()})
	return found(err, identityapp.ErrUserNotFound)
}

func found(err, notFound error) (bool, error) {
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, notFound):
		return false, nil
	default:
		return false, fmt.Errorf("conferindo sujeito: %w", err)
	}
}
