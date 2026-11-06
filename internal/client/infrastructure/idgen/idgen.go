// Package idgen gera os IDs de client.
package idgen

import (
	"fmt"
	"uuid"

	"github.com/diegodesousas841/authenticator/internal/client/domain"
)

// IDs implementa application.IDGenerator com UUIDv7, que cresce na ordem de
// geração: as inserções ficam juntas no fim do índice, e a listagem por ID
// segue a ordem de criação. O ID é também o client_id do OAuth.
type IDs struct{}

// NewID devolve um ID novo.
func (IDs) NewID() (domain.ClientID, error) {
	id, err := domain.ParseClientID(uuid.NewV7().String())
	if err != nil {
		return domain.ClientID{}, fmt.Errorf("gerando ID de client: %w", err)
	}
	return id, nil
}
