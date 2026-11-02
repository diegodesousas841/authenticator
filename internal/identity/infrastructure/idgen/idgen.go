// Package idgen gera os IDs de usuário.
package idgen

import (
	"fmt"
	"uuid"

	"github.com/diegodesousas841/authenticator/internal/identity/domain"
)

// IDs implementa application.IDGenerator com UUIDv7, que cresce na ordem de
// geração: as inserções ficam juntas no fim do índice, e a listagem por ID
// segue a ordem de criação.
type IDs struct{}

// NewID devolve um ID novo.
func (IDs) NewID() (domain.UserID, error) {
	id, err := domain.ParseUserID(uuid.NewV7().String())
	if err != nil {
		return domain.UserID{}, fmt.Errorf("gerando ID de usuário: %w", err)
	}
	return id, nil
}
