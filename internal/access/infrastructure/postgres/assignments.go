package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/diegodesousas841/authenticator/internal/access/application"
	"github.com/diegodesousas841/authenticator/internal/access/domain"
	"github.com/diegodesousas841/authenticator/internal/platform/postgres"
)

// assignmentRoleConstraint é a chave estrangeira para roles, traduzida em
// ErrRoleNotFound.
const assignmentRoleConstraint = "role_assignments_role_fkey"

// Assignments implementa as portas de atribuição de papéis.
type Assignments struct {
	pool *postgres.Pool
}

// NewAssignments monta o repositório sobre pool.
func NewAssignments(pool *postgres.Pool) *Assignments {
	return &Assignments{pool: pool}
}

// Assign grava a atribuição. Repetir uma atribuição não muda nada. Devolve
// application.ErrRoleNotFound se o papel não existe no tenant.
func (r *Assignments) Assign(ctx context.Context, assignment domain.Assignment) error {
	err := postgres.InTenant(ctx, r.pool, assignment.TenantID.String(), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`INSERT INTO role_assignments (tenant_id, role_id, subject_type, subject_id, created_at)
			 VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING`,
			assignment.TenantID.String(), assignment.RoleID.String(), string(assignment.Subject.Type),
			assignment.Subject.ID.String(), assignment.CreatedAt,
		)
		return err
	})
	var pgErr *pgconn.PgError
	switch {
	case errors.As(err, &pgErr) && pgErr.Code == foreignKeyViolation && pgErr.ConstraintName == assignmentRoleConstraint:
		return application.ErrRoleNotFound
	case err != nil:
		return fmt.Errorf("atribuindo papel %s: %w", assignment.RoleID, err)
	}
	return nil
}

// Unassign apaga a atribuição. Apagar uma que não existe não muda nada.
func (r *Assignments) Unassign(ctx context.Context, tenantID domain.TenantID, roleID domain.RoleID, subject domain.Subject) error {
	err := postgres.InTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`DELETE FROM role_assignments WHERE tenant_id = $1 AND role_id = $2 AND subject_type = $3 AND subject_id = $4`,
			tenantID.String(), roleID.String(), string(subject.Type), subject.ID.String(),
		)
		return err
	})
	if err != nil {
		return fmt.Errorf("tirando papel %s: %w", roleID, err)
	}
	return nil
}

// RolesOf devolve os papéis atribuídos ao sujeito, em ordem de ID.
func (r *Assignments) RolesOf(ctx context.Context, tenantID domain.TenantID, subject domain.Subject) ([]domain.Role, error) {
	var roles []domain.Role
	err := postgres.InTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT `+roleColumns+` FROM roles WHERE tenant_id = $1 AND id IN (
			   SELECT role_id FROM role_assignments WHERE tenant_id = $1 AND subject_type = $2 AND subject_id = $3
			 ) ORDER BY id`,
			tenantID.String(), string(subject.Type), subject.ID.String())
		if err != nil {
			return err
		}
		roles, err = collectRoles(rows)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("lendo papéis de %s: %w", subject.ID, err)
	}
	return roles, nil
}
