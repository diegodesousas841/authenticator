package application

import (
	"context"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/identity/domain"
)

// RegisterUserInput pede um usuário novo num tenant.
type RegisterUserInput struct {
	TenantID string
	Email    string
	Name     string
	Password string
}

// RegisterUser cadastra um usuário com e-mail e senha.
type RegisterUser struct {
	users  UserCreator
	hasher PasswordHasher
	ids    IDGenerator
	clock  Clock
}

// NewRegisterUser monta o caso de uso.
func NewRegisterUser(users UserCreator, hasher PasswordHasher, ids IDGenerator, clock Clock) *RegisterUser {
	return &RegisterUser{users: users, hasher: hasher, ids: ids, clock: clock}
}

// Execute valida a entrada, calcula o hash da senha e grava o usuário. Devolve
// domain.ErrInvalidTenantID, domain.ErrInvalidEmail, domain.ErrInvalidName,
// domain.ErrInvalidPassword, ErrEmailTaken ou ErrTenantNotFound, embrulhados.
func (uc *RegisterUser) Execute(ctx context.Context, in RegisterUserInput) (UserOutput, error) {
	// Tudo é validado antes do hash, que é caro.
	tenantID, err := domain.ParseTenantID(in.TenantID)
	if err != nil {
		return UserOutput{}, fmt.Errorf("cadastrando usuário: %w", err)
	}
	email, err := domain.NewEmail(in.Email)
	if err != nil {
		return UserOutput{}, fmt.Errorf("cadastrando usuário no tenant %s: %w", tenantID, err)
	}
	name, err := domain.NewName(in.Name)
	if err != nil {
		return UserOutput{}, fmt.Errorf("cadastrando usuário no tenant %s: %w", tenantID, err)
	}
	password, err := domain.NewPassword(in.Password)
	if err != nil {
		return UserOutput{}, fmt.Errorf("cadastrando usuário no tenant %s: %w", tenantID, err)
	}

	id, err := uc.ids.NewID()
	if err != nil {
		return UserOutput{}, fmt.Errorf("gerando ID de usuário no tenant %s: %w", tenantID, err)
	}
	hash, err := uc.hasher.Hash(ctx, password)
	if err != nil {
		return UserOutput{}, fmt.Errorf("calculando o hash da senha do usuário %s: %w", id, err)
	}

	user := domain.NewUser(id, tenantID, email, name, hash, uc.clock.Now())
	if err := uc.users.Create(ctx, user); err != nil {
		return UserOutput{}, fmt.Errorf("cadastrando usuário %s no tenant %s: %w", id, tenantID, err)
	}
	return toUserOutput(user), nil
}
