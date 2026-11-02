// Package postgres implementa as portas de tenant no Postgres, com a tabela de
// migrations/00001_create_tenants.sql.
package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diegodesousas841/authenticator/internal/tenant/application"
	"github.com/diegodesousas841/authenticator/internal/tenant/domain"
)

const (
	// uniqueViolation é o SQLSTATE de chave única repetida.
	uniqueViolation = "23505"
	// slugConstraint é a restrição única do slug, traduzida em ErrSlugTaken.
	slugConstraint = "tenants_slug_key"
	// tenantColumns são as colunas lidas por scanTenant, nesta ordem.
	tenantColumns = "id::text, slug, name, status, created_at, updated_at"
)

// Tenants implementa as portas de persistência de tenant.
type Tenants struct {
	pool *pgxpool.Pool
}

// NewTenants monta o repositório sobre pool.
func NewTenants(pool *pgxpool.Pool) *Tenants {
	return &Tenants{pool: pool}
}

// Create grava o tenant. Devolve application.ErrSlugTaken se o slug já existe.
func (r *Tenants) Create(ctx context.Context, tenant domain.Tenant) error {
	_, err := r.pool.Exec(ctx,
		`INSERT INTO tenants (id, slug, name, status, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6)`,
		tenant.ID.String(), tenant.Slug.String(), tenant.Name.String(), string(tenant.Status), tenant.CreatedAt, tenant.UpdatedAt,
	)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == uniqueViolation && pgErr.ConstraintName == slugConstraint {
		return application.ErrSlugTaken
	}
	if err != nil {
		return fmt.Errorf("gravando tenant %s: %w", tenant.Slug, err)
	}
	return nil
}

// Update grava nome, status e data de atualização; slug e criação não mudam.
// Só grava se o updated_at no banco ainda for expectedUpdatedAt, o valor lido
// antes da mudança. Devolve application.ErrTenantNotFound se o tenant não
// existe e application.ErrTenantConflict se outra gravação o alterou.
func (r *Tenants) Update(ctx context.Context, tenant domain.Tenant, expectedUpdatedAt time.Time) error {
	tag, err := r.pool.Exec(ctx,
		`UPDATE tenants SET name = $2, status = $3, updated_at = $4 WHERE id = $1 AND updated_at = $5`,
		tenant.ID.String(), tenant.Name.String(), string(tenant.Status), tenant.UpdatedAt, expectedUpdatedAt,
	)
	if err != nil {
		return fmt.Errorf("atualizando tenant %s: %w", tenant.ID, err)
	}
	if tag.RowsAffected() == 0 {
		return r.missingOrConflict(ctx, tenant.ID)
	}
	return nil
}

// missingOrConflict explica um Update que não achou a linha. Tenants nunca são
// apagados, então a linha que existe agora já existia no Update: o que falhou
// foi o updated_at.
func (r *Tenants) missingOrConflict(ctx context.Context, id domain.ID) error {
	var exists bool
	err := r.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM tenants WHERE id = $1)`, id.String()).Scan(&exists)
	if err != nil {
		return fmt.Errorf("conferindo tenant %s: %w", id, err)
	}
	if !exists {
		return application.ErrTenantNotFound
	}
	return application.ErrTenantConflict
}

// FindByID devolve o tenant id. Devolve application.ErrTenantNotFound se não
// existe.
func (r *Tenants) FindByID(ctx context.Context, id domain.ID) (domain.Tenant, error) {
	row := r.pool.QueryRow(ctx, `SELECT `+tenantColumns+` FROM tenants WHERE id = $1`, id.String())
	return findOne(row, id.String())
}

// FindBySlug devolve o tenant slug. Devolve application.ErrTenantNotFound se
// não existe.
func (r *Tenants) FindBySlug(ctx context.Context, slug domain.Slug) (domain.Tenant, error) {
	row := r.pool.QueryRow(ctx, `SELECT `+tenantColumns+` FROM tenants WHERE slug = $1`, slug.String())
	return findOne(row, slug.String())
}

// List devolve até limit tenants com slug maior que after, em ordem de slug.
func (r *Tenants) List(ctx context.Context, after string, limit int) ([]domain.Tenant, error) {
	rows, err := r.pool.Query(ctx,
		`SELECT `+tenantColumns+` FROM tenants WHERE slug > $1 ORDER BY slug LIMIT $2`, after, limit)
	if err != nil {
		return nil, fmt.Errorf("listando tenants: %w", err)
	}
	tenants, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.Tenant, error) {
		return scanTenant(row)
	})
	if err != nil {
		return nil, fmt.Errorf("listando tenants: %w", err)
	}
	return tenants, nil
}

func findOne(row pgx.Row, key string) (domain.Tenant, error) {
	tenant, err := scanTenant(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Tenant{}, application.ErrTenantNotFound
	}
	if err != nil {
		return domain.Tenant{}, fmt.Errorf("lendo tenant %s: %w", key, err)
	}
	return tenant, nil
}

// scanTenant lê as colunas de tenantColumns e as valida pelo domínio, para que
// um dado corrompido no banco vire erro em vez de tenant inválido.
func scanTenant(row pgx.Row) (domain.Tenant, error) {
	var rawID, rawSlug, rawName, rawStatus string
	var createdAt, updatedAt time.Time
	if err := row.Scan(&rawID, &rawSlug, &rawName, &rawStatus, &createdAt, &updatedAt); err != nil {
		return domain.Tenant{}, err
	}

	id, err := domain.ParseID(rawID)
	if err != nil {
		return domain.Tenant{}, err
	}
	slug, err := domain.NewSlug(rawSlug)
	if err != nil {
		return domain.Tenant{}, err
	}
	name, err := domain.NewName(rawName)
	if err != nil {
		return domain.Tenant{}, err
	}
	status := domain.Status(rawStatus)
	if status != domain.StatusActive && status != domain.StatusDisabled {
		return domain.Tenant{}, fmt.Errorf("status de tenant desconhecido: %q", rawStatus)
	}
	return domain.Tenant{
		ID: id, Slug: slug, Name: name, Status: status,
		CreatedAt: createdAt.UTC(), UpdatedAt: updatedAt.UTC(),
	}, nil
}
