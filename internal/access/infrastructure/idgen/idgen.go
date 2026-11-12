// Package idgen gera os IDs de access.
package idgen

import (
	"fmt"
	"uuid"

	"github.com/diegodesousas841/authenticator/internal/access/domain"
)

// IDs implementa os geradores de ID da aplicação com UUIDv7, que cresce na
// ordem de geração: as inserções ficam juntas no fim do índice, e a listagem por
// ID segue a ordem de criação.
type IDs struct{}

// NewAPIID devolve um ID novo de API.
func (IDs) NewAPIID() (domain.APIID, error) {
	id, err := domain.ParseAPIID(uuid.NewV7().String())
	if err != nil {
		return domain.APIID{}, fmt.Errorf("gerando ID de API: %w", err)
	}
	return id, nil
}

// NewRoleID devolve um ID novo de papel.
func (IDs) NewRoleID() (domain.RoleID, error) {
	id, err := domain.ParseRoleID(uuid.NewV7().String())
	if err != nil {
		return domain.RoleID{}, fmt.Errorf("gerando ID de papel: %w", err)
	}
	return id, nil
}
