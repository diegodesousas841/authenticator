// Package application guarda os casos de uso de identity e as portas de que
// precisam para persistir usuários, transformar senhas em hash, gerar IDs e
// ler o relógio. As portas são implementadas na infraestrutura.
package application

import (
	"context"
	"time"

	"github.com/diegodesousas841/authenticator/internal/identity/domain"
)

const (
	// ErrUserNotFound indica um usuário que não existe no tenant.
	ErrUserNotFound domain.Error = "user_not_found"
	// ErrEmailTaken indica um e-mail já usado por outro usuário do tenant.
	ErrEmailTaken domain.Error = "email_taken"
	// ErrTenantNotFound indica um tenant que não existe.
	ErrTenantNotFound domain.Error = "tenant_not_found"
	// ErrInvalidCredentials indica e-mail ou senha incorretos, sem dizer qual
	// dos dois, para não revelar quais e-mails existem no tenant.
	ErrInvalidCredentials domain.Error = "invalid_credentials" //nolint:gosec // G101: é o código público do erro, não uma credencial.
)

// UserCreator grava usuários novos.
type UserCreator interface {
	// Create grava user. Devolve ErrEmailTaken se o e-mail já existe no
	// tenant e ErrTenantNotFound se o tenant não existe.
	Create(ctx context.Context, user domain.User) error
}

// UserFinder lê um usuário pelo ID.
type UserFinder interface {
	// FindByID devolve o usuário id do tenant. Devolve ErrUserNotFound se ele
	// não existe ou é de outro tenant.
	FindByID(ctx context.Context, tenantID domain.TenantID, id domain.UserID) (domain.User, error)
}

// UserEmailFinder lê um usuário pelo e-mail.
type UserEmailFinder interface {
	// FindByEmail devolve o usuário do tenant com email. Devolve
	// ErrUserNotFound se ele não existe no tenant.
	FindByEmail(ctx context.Context, tenantID domain.TenantID, email domain.Email) (domain.User, error)
}

// UserLister lista os usuários de um tenant em páginas.
type UserLister interface {
	// List devolve até limit usuários do tenant com ID maior que after, em
	// ordem crescente de ID. after zero começa do primeiro. Um tenant que não
	// existe não tem usuários: a lista volta vazia.
	List(ctx context.Context, tenantID domain.TenantID, after domain.UserID, limit int) ([]domain.User, error)
}

// PasswordHasher calcula o hash de uma senha.
type PasswordHasher interface {
	// Hash devolve o hash de password. O cálculo é caro e pode esperar por
	// vaga; se ctx acabar antes, devolve o erro de ctx.
	Hash(ctx context.Context, password domain.Password) (domain.PasswordHash, error)
}

// PasswordVerifier confere uma senha contra um hash.
type PasswordVerifier interface {
	// Verify diz se password confere com hash. Senha errada é false, sem
	// erro: o erro fica para falha do verificador, como hash malformado ou
	// ctx encerrado na espera por vaga.
	Verify(ctx context.Context, hash domain.PasswordHash, password domain.Password) (bool, error)
}

// PasswordChecker confere senhas e também calcula hashes, para gerar o hash
// fictício do AuthenticateUser.
type PasswordChecker interface {
	PasswordHasher
	PasswordVerifier
}

// IDGenerator gera IDs novos de usuário.
type IDGenerator interface {
	NewID() (domain.UserID, error)
}

// Clock diz a hora atual.
type Clock interface {
	Now() time.Time
}
