package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/diegodesousas841/authenticator/internal/access/application"
	"github.com/diegodesousas841/authenticator/internal/access/domain"
	"github.com/diegodesousas841/authenticator/internal/platform/postgres"
)

// nilUUID é menor que qualquer UUID gerado: o cursor da primeira página.
const nilUUID = "00000000-0000-0000-0000-000000000000"

// Update grava as permissões e o updated_at da API, desde que a gravada ainda
// tenha updated_at igual a expectedUpdatedAt. Devolve
// application.ErrAPINotFound se ela não existe no tenant e
// application.ErrAPIConflict se outra gravação a alterou desde a leitura.
func (r *APIs) Update(ctx context.Context, api domain.API, expectedUpdatedAt time.Time) error {
	err := postgres.InTenant(ctx, r.pool, api.TenantID.String(), func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx,
			`UPDATE apis SET permissions = $3, updated_at = $4 WHERE tenant_id = $1 AND id = $2 AND updated_at = $5`,
			api.TenantID.String(), api.ID.String(), api.Permissions.Strings(), api.UpdatedAt, expectedUpdatedAt,
		)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return missingAPIOrConflict(ctx, tx, api)
		}
		return nil
	})
	switch {
	case errors.Is(err, application.ErrAPINotFound):
		return application.ErrAPINotFound
	case errors.Is(err, application.ErrAPIConflict):
		return application.ErrAPIConflict
	case err != nil:
		return fmt.Errorf("gravando API %s: %w", api.ID, err)
	}
	return nil
}

// missingAPIOrConflict explica um Update que não achou a linha. APIs nunca são
// apagadas, então a linha que existe agora já existia no Update: o que falhou
// foi o updated_at.
func missingAPIOrConflict(ctx context.Context, tx pgx.Tx, api domain.API) error {
	var exists bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM apis WHERE tenant_id = $1 AND id = $2)`,
		api.TenantID.String(), api.ID.String()).Scan(&exists)
	switch {
	case err != nil:
		return fmt.Errorf("conferindo API %s: %w", api.ID, err)
	case !exists:
		return application.ErrAPINotFound
	default:
		return application.ErrAPIConflict
	}
}

// List devolve até limit APIs do tenant com ID maior que after, em ordem de ID.
// after zero começa da primeira.
func (r *APIs) List(ctx context.Context, tenantID domain.TenantID, after domain.APIID, limit int) ([]domain.API, error) {
	cursor := after.String()
	if cursor == "" {
		cursor = nilUUID
	}
	var apis []domain.API
	err := postgres.InTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT `+apiColumns+` FROM apis WHERE tenant_id = $1 AND id > $2 ORDER BY id LIMIT $3`,
			tenantID.String(), cursor, limit)
		if err != nil {
			return err
		}
		apis, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.API, error) {
			return scanAPI(row)
		})
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("listando APIs do tenant %s: %w", tenantID, err)
	}
	return apis, nil
}
