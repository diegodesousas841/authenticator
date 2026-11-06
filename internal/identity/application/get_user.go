package application

import (
	"context"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/identity/domain"
)

// GetUserInput pede um usuário do tenant pelo ID.
type GetUserInput struct {
	TenantID string
	ID       string
}

// GetUser lê um usuário.
type GetUser struct {
	users UserFinder
}

// NewGetUser monta o caso de uso.
func NewGetUser(users UserFinder) *GetUser {
	return &GetUser{users: users}
}

// Execute devolve o usuário. Devolve ErrTenantNotFound ou ErrUserNotFound,
// embrulhados, também para um ID malformado, que nunca identificou ninguém.
func (uc *GetUser) Execute(ctx context.Context, in GetUserInput) (UserOutput, error) {
	tenantID, err := domain.ParseTenantID(in.TenantID)
	if err != nil {
		return UserOutput{}, fmt.Errorf("lendo usuário: %w: %w", ErrTenantNotFound, err)
	}
	id, err := domain.ParseUserID(in.ID)
	if err != nil {
		return UserOutput{}, fmt.Errorf("lendo usuário do tenant %s: %w: %w", tenantID, ErrUserNotFound, err)
	}
	user, err := uc.users.FindByID(ctx, tenantID, id)
	if err != nil {
		return UserOutput{}, fmt.Errorf("lendo usuário %s do tenant %s: %w", id, tenantID, err)
	}
	return toUserOutput(user), nil
}
