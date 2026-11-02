// Package application guarda os casos de uso de tenant e as portas de que
// precisam para persistir tenants, gerar IDs e ler o relógio. As portas são
// implementadas na infraestrutura.
package application

import (
	"context"
	"errors"
	"time"

	"github.com/diegodesousas841/authenticator/internal/tenant/domain"
)

var (
	// ErrTenantNotFound indica um tenant que não existe.
	ErrTenantNotFound = errors.New("tenant não encontrado")
	// ErrSlugTaken indica um slug já usado por outro tenant.
	ErrSlugTaken = errors.New("slug já usado por outro tenant")
	// ErrTenantDisabled indica um tenant que existe, mas está desativado.
	ErrTenantDisabled = errors.New("tenant desativado")
	// ErrTenantConflict indica um tenant que outra requisição alterou entre a
	// leitura e a gravação.
	ErrTenantConflict = errors.New("tenant alterado por outra requisição")
)

// TenantCreator grava tenants novos.
type TenantCreator interface {
	// Create grava tenant. Devolve ErrSlugTaken se o slug já existe.
	Create(ctx context.Context, tenant domain.Tenant) error
}

// TenantFinder lê um tenant pelo ID.
type TenantFinder interface {
	// FindByID devolve o tenant id. Devolve ErrTenantNotFound se não existe.
	FindByID(ctx context.Context, id domain.ID) (domain.Tenant, error)
}

// TenantUpdater lê um tenant e grava as mudanças.
type TenantUpdater interface {
	TenantFinder
	// Update grava tenant por cima do tenant com o mesmo ID, desde que o
	// gravado ainda tenha UpdatedAt igual a expectedUpdatedAt, o valor lido
	// antes da mudança. Devolve ErrTenantNotFound se ele não existe e
	// ErrTenantConflict se outra gravação o alterou desde a leitura.
	Update(ctx context.Context, tenant domain.Tenant, expectedUpdatedAt time.Time) error
}

// TenantLister lista tenants em páginas.
type TenantLister interface {
	// List devolve até limit tenants com slug maior que after, em ordem
	// crescente de slug. after vazio começa do primeiro.
	List(ctx context.Context, after string, limit int) ([]domain.Tenant, error)
}

// TenantSlugFinder lê um tenant pelo slug.
type TenantSlugFinder interface {
	// FindBySlug devolve o tenant slug. Devolve ErrTenantNotFound se não
	// existe.
	FindBySlug(ctx context.Context, slug domain.Slug) (domain.Tenant, error)
}

// IDGenerator gera IDs novos de tenant.
type IDGenerator interface {
	NewID() (domain.ID, error)
}

// Clock diz a hora atual.
type Clock interface {
	Now() time.Time
}
