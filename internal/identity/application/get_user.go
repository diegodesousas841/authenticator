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

// Execute devolve o usuário. Devolve domain.ErrInvalidTenantID,
// domain.ErrInvalidUserID ou ErrUserNotFound, embrulhados.
func (uc *GetUser) Execute(ctx context.Context, in GetUserInput) (UserOutput, error) {
	tenantID, err := domain.ParseTenantID(in.TenantID)
	if err != nil {
		return UserOutput{}, fmt.Errorf("lendo usuário: %w", err)
	}
	id, err := domain.ParseUserID(in.ID)
	if err != nil {
		return UserOutput{}, fmt.Errorf("lendo usuário do tenant %s: %w", tenantID, err)
	}
	user, err := uc.users.FindByID(ctx, tenantID, id)
	if err != nil {
		return UserOutput{}, fmt.Errorf("lendo usuário %s do tenant %s: %w", id, tenantID, err)
	}
	return toUserOutput(user), nil
}
