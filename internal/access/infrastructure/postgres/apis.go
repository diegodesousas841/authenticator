// Package postgres implementa as portas de access no Postgres, com as tabelas
// de migrations/. Todo acesso roda em postgres.InTenant: a política de
// Row-Level Security só deixa a transação enxergar e gravar linhas do próprio
// tenant (veja docs/adr/0005-multitenancy-rls.md).
package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/diegodesousas841/authenticator/internal/access/application"
	"github.com/diegodesousas841/authenticator/internal/access/domain"
	"github.com/diegodesousas841/authenticator/internal/platform/postgres"
)

const (
	// SQLSTATE de chave estrangeira sem par e de valor único repetido.
	foreignKeyViolation = "23503"
	uniqueViolation     = "23505"
	// apiTenantConstraint é a chave estrangeira para tenants, traduzida em
	// ErrTenantNotFound.
	apiTenantConstraint = "apis_tenant_id_fkey"
	// audienceConstraint é a unicidade do audience no tenant, traduzida em
	// ErrAudienceTaken.
	audienceConstraint = "apis_audience_key"
	// apiColumns são as colunas lidas por scanAPI, nesta ordem.
	apiColumns = `tenant_id::text, id::text, audience, name, permissions, created_at, updated_at`
)

// APIs implementa as portas de persistência de API.
type APIs struct {
	pool *postgres.Pool
}

// NewAPIs monta o repositório sobre pool.
func NewAPIs(pool *postgres.Pool) *APIs {
	return &APIs{pool: pool}
}

// Create grava a API. Devolve application.ErrTenantNotFound se o tenant não
// existe e application.ErrAudienceTaken se o audience já existe nele.
func (r *APIs) Create(ctx context.Context, api domain.API) error {
	err := postgres.InTenant(ctx, r.pool, api.TenantID.String(), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`INSERT INTO apis (tenant_id, id, audience, name, permissions, created_at, updated_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7)`,
			api.TenantID.String(), api.ID.String(), api.Audience.String(), api.Name.String(),
			api.Permissions.Strings(), api.CreatedAt, api.UpdatedAt,
		)
		return err
	})
	var pgErr *pgconn.PgError
	switch {
	case errors.As(err, &pgErr) && pgErr.Code == foreignKeyViolation && pgErr.ConstraintName == apiTenantConstraint:
		return application.ErrTenantNotFound
	case errors.As(err, &pgErr) && pgErr.Code == uniqueViolation && pgErr.ConstraintName == audienceConstraint:
		return application.ErrAudienceTaken
	case err != nil:
		return fmt.Errorf("gravando API %s: %w", api.ID, err)
	}
	return nil
}

// FindByID devolve a API id do tenant. Devolve application.ErrAPINotFound se
// ela não existe no tenant.
func (r *APIs) FindByID(ctx context.Context, tenantID domain.TenantID, id domain.APIID) (domain.API, error) {
	return r.findOne(ctx, tenantID, `id = $2`, id.String())
}

// FindByAudience devolve a API do tenant com o audience. Devolve
// application.ErrAPINotFound se ela não existe no tenant.
func (r *APIs) FindByAudience(ctx context.Context, tenantID domain.TenantID, audience domain.Audience) (domain.API, error) {
	return r.findOne(ctx, tenantID, `audience = $2`, audience.String())
}

func (r *APIs) findOne(ctx context.Context, tenantID domain.TenantID, condition, value string) (domain.API, error) {
	var api domain.API
	err := postgres.InTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		var err error
		api, err = scanAPI(tx.QueryRow(ctx,
			`SELECT `+apiColumns+` FROM apis WHERE tenant_id = $1 AND `+condition, tenantID.String(), value))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.API{}, application.ErrAPINotFound
	}
	if err != nil {
		return domain.API{}, fmt.Errorf("lendo API %s do tenant %s: %w", value, tenantID, err)
	}
	return api, nil
}

// scanAPI lê as colunas de apiColumns e as valida pelo domínio, para que um
// dado corrompido no banco vire erro em vez de API inválida.
func scanAPI(row pgx.Row) (domain.API, error) {
	var rawTenant, rawID, rawAudience, rawName string
	var rawPermissions []string
	var createdAt, updatedAt time.Time
	if err := row.Scan(&rawTenant, &rawID, &rawAudience, &rawName, &rawPermissions, &createdAt, &updatedAt); err != nil {
		return domain.API{}, err
	}

	tenantID, err := domain.ParseTenantID(rawTenant)
	if err != nil {
		return domain.API{}, err
	}
	id, err := domain.ParseAPIID(rawID)
	if err != nil {
		return domain.API{}, err
	}
	audience, err := domain.NewAudience(rawAudience)
	if err != nil {
		return domain.API{}, err
	}
	name, err := domain.NewName(rawName)
	if err != nil {
		return domain.API{}, err
	}
	permissions, err := domain.NewPermissions(rawPermissions)
	if err != nil {
		return domain.API{}, err
	}
	return domain.API{
		ID: id, TenantID: tenantID, Audience: audience, Name: name, Permissions: permissions,
		CreatedAt: createdAt.UTC(), UpdatedAt: updatedAt.UTC(),
	}, nil
}
