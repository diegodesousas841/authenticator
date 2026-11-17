// Package oauth cria a primeira chave do tenant de sistema chamando a
// aplicação do contexto oauth.
package oauth

import (
	"context"
	"fmt"

	oauthapp "github.com/diegodesousas841/authenticator/internal/oauth/application"
)

// Rotation é o caso de uso de oauth que cria a próxima chave do tenant.
type Rotation interface {
	Execute(ctx context.Context, in oauthapp.RotateKeyInput) (oauthapp.KeyOutput, error)
}

// Keys implementa application.KeyCreator.
type Keys struct {
	keys Rotation
}

// NewKeys monta o Keys.
func NewKeys(keys Rotation) Keys {
	return Keys{keys: keys}
}

// CreateFirst cria a primeira chave do tenant, que assina desde já.
func (k Keys) CreateFirst(ctx context.Context, tenantID string) error {
	if _, err := k.keys.Execute(ctx, oauthapp.RotateKeyInput{TenantID: tenantID}); err != nil {
		return fmt.Errorf("criando a chave do tenant %s: %w", tenantID, err)
	}
	return nil
}
