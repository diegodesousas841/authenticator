// Package idgen gera os IDs de tenant.
package idgen

import (
	"fmt"
	"uuid"

	"github.com/diegodesousas841/authenticator/internal/tenant/domain"
)

// IDs implementa application.IDGenerator com UUIDv7, que cresce na ordem de
// geração e mantém as inserções juntas no fim do índice da chave primária.
type IDs struct{}

// NewID devolve um ID novo.
func (IDs) NewID() (domain.ID, error) {
	id, err := domain.ParseID(uuid.NewV7().String())
	if err != nil {
		return domain.ID{}, fmt.Errorf("gerando ID de tenant: %w", err)
	}
	return id, nil
}
