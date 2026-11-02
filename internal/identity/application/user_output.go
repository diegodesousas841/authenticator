package application

import (
	"time"

	"github.com/diegodesousas841/authenticator/internal/identity/domain"
)

// UserOutput é um usuário como os casos de uso o devolvem. O hash da senha
// nunca sai da aplicação.
type UserOutput struct {
	ID        string
	TenantID  string
	Email     string
	Name      string
	CreatedAt time.Time
	UpdatedAt time.Time
}

func toUserOutput(user domain.User) UserOutput {
	return UserOutput{
		ID:        user.ID.String(),
		TenantID:  user.TenantID.String(),
		Email:     user.Email.String(),
		Name:      user.Name.String(),
		CreatedAt: user.CreatedAt,
		UpdatedAt: user.UpdatedAt,
	}
}
