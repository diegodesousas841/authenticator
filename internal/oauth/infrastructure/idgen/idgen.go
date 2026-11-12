// Package idgen gera os IDs de oauth.
package idgen

import (
	"fmt"
	"uuid"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// IDs implementa application.KeyIDGenerator com UUIDv7, que cresce na ordem de
// geração, como as chaves de um tenant.
type IDs struct{}

// NewKeyID devolve um ID novo de chave.
func (IDs) NewKeyID() (domain.KeyID, error) {
	id, err := domain.ParseKeyID(uuid.NewV7().String())
	if err != nil {
		return domain.KeyID{}, fmt.Errorf("gerando ID de chave: %w", err)
	}
	return id, nil
}
