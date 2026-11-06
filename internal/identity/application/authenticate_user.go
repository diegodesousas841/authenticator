package application

import (
	"context"
	"errors"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/identity/domain"
)

// dummyPlaintext só existe para gerar o hash fictício. Conferir uma senha
// contra esse hash nunca autentica ninguém: não há usuário dono dele.
const dummyPlaintext = "senha fictícia que não pertence a nenhum usuário"

// AuthenticateUserInput pede a autenticação de um usuário do tenant.
type AuthenticateUserInput struct {
	TenantID string
	Email    string
	Password string
}

// AuthenticateUser confere e-mail e senha de um usuário. Não diz se o e-mail
// existe: quando não existe, confere a senha contra um hash fictício, para
// gastar o mesmo tempo, e devolve o mesmo erro de uma senha errada.
type AuthenticateUser struct {
	users     UserEmailFinder
	passwords PasswordVerifier
	dummyHash domain.PasswordHash
}

// NewAuthenticateUser monta o caso de uso e calcula o hash fictício, com os
// parâmetros atuais do hasher. Por isso recebe ctx e pode falhar: roda uma
// vez, na inicialização do processo.
func NewAuthenticateUser(ctx context.Context, users UserEmailFinder, passwords PasswordChecker) (*AuthenticateUser, error) {
	dummy, err := domain.NewPassword(dummyPlaintext)
	if err != nil {
		return nil, fmt.Errorf("criando a senha fictícia: %w", err)
	}
	dummyHash, err := passwords.Hash(ctx, dummy)
	if err != nil {
		return nil, fmt.Errorf("calculando o hash fictício: %w", err)
	}
	return &AuthenticateUser{users: users, passwords: passwords, dummyHash: dummyHash}, nil
}

// Execute devolve o usuário dono do e-mail e da senha. Devolve
// ErrInvalidCredentials, embrulhado, quando o e-mail não existe no tenant, a
// senha não confere ou um dos dois nem passa na validação, e
// ErrTenantNotFound para um tenant malformado.
func (uc *AuthenticateUser) Execute(ctx context.Context, in AuthenticateUserInput) (UserOutput, error) {
	tenantID, err := domain.ParseTenantID(in.TenantID)
	if err != nil {
		return UserOutput{}, fmt.Errorf("autenticando usuário: %w: %w", ErrTenantNotFound, err)
	}
	// O erro de validação não é embrulhado: ele repetiria o e-mail digitado.
	invalid := fmt.Errorf("autenticando usuário no tenant %s: %w", tenantID, ErrInvalidCredentials)
	email, err := domain.NewEmail(in.Email)
	if err != nil {
		return UserOutput{}, invalid
	}
	password, err := domain.NewPassword(in.Password)
	if err != nil {
		return UserOutput{}, invalid
	}

	user, err := uc.users.FindByEmail(ctx, tenantID, email)
	switch {
	case errors.Is(err, ErrUserNotFound):
		if _, err := uc.passwords.Verify(ctx, uc.dummyHash, password); err != nil {
			return UserOutput{}, fmt.Errorf("conferindo a senha no tenant %s: %w", tenantID, err)
		}
		return UserOutput{}, invalid
	case err != nil:
		return UserOutput{}, fmt.Errorf("autenticando usuário no tenant %s: %w", tenantID, err)
	}

	ok, err := uc.passwords.Verify(ctx, user.PasswordHash, password)
	if err != nil {
		return UserOutput{}, fmt.Errorf("conferindo a senha no tenant %s: %w", tenantID, err)
	}
	if !ok {
		return UserOutput{}, invalid
	}
	return toUserOutput(user), nil
}
