// Package identity cadastra o primeiro administrador chamando a aplicação do
// contexto identity.
package identity

import (
	"context"
	"fmt"

	identityapp "github.com/diegodesousas841/authenticator/internal/identity/application"
)

// Registration é o caso de uso de identity que cadastra um usuário.
type Registration interface {
	Execute(ctx context.Context, in identityapp.RegisterUserInput) (identityapp.UserOutput, error)
}

// Registrar implementa application.UserRegistrar.
type Registrar struct {
	users Registration
}

// NewRegistrar monta o Registrar.
func NewRegistrar(users Registration) Registrar {
	return Registrar{users: users}
}

// Register devolve o ID do usuário novo.
func (r Registrar) Register(ctx context.Context, tenantID, email, name, password string) (string, error) {
	out, err := r.users.Execute(ctx, identityapp.RegisterUserInput{TenantID: tenantID, Email: email, Name: name, Password: password})
	if err != nil {
		return "", fmt.Errorf("cadastrando %s no tenant %s: %w", email, tenantID, err)
	}
	return out.ID, nil
}
