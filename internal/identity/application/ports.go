// Package application guarda os casos de uso de identity e as portas de que
// precisam para persistir usuários, transformar senhas em hash, gerar IDs e
// ler o relógio. As portas são implementadas na infraestrutura.
package application

import (
	"context"
	"errors"
	"time"

	"github.com/diegodesousas841/authenticator/internal/identity/domain"
)

var (
	// ErrEmailTaken indica um e-mail já usado por outro usuário do tenant.
	ErrEmailTaken = errors.New("e-mail já usado por outro usuário do tenant")
	// ErrTenantNotFound indica um tenant que não existe.
	ErrTenantNotFound = errors.New("tenant não encontrado")
)

// UserCreator grava usuários novos.
type UserCreator interface {
	// Create grava user. Devolve ErrEmailTaken se o e-mail já existe no
	// tenant e ErrTenantNotFound se o tenant não existe.
	Create(ctx context.Context, user domain.User) error
}

// PasswordHasher calcula o hash de uma senha.
type PasswordHasher interface {
	// Hash devolve o hash de password. O cálculo é caro e pode esperar por
	// vaga; se ctx acabar antes, devolve o erro de ctx.
	Hash(ctx context.Context, password domain.Password) (domain.PasswordHash, error)
}

// IDGenerator gera IDs novos de usuário.
type IDGenerator interface {
	NewID() (domain.UserID, error)
}

// Clock diz a hora atual.
type Clock interface {
	Now() time.Time
}
