package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/diegodesousas841/authenticator/internal/access/application"
	"github.com/diegodesousas841/authenticator/internal/access/domain"
	"github.com/diegodesousas841/authenticator/internal/platform/postgres"
)

const (
	// roleTenantConstraint é a chave estrangeira para tenants, traduzida em
	// ErrTenantNotFound.
	roleTenantConstraint = "roles_tenant_id_fkey"
	// roleNameConstraint é a unicidade do nome no tenant, traduzida em
	// ErrRoleNameTaken.
	roleNameConstraint = "roles_name_key"
	// rolePermissionSeparator separa a API da permissão na coluna permissions.
	rolePermissionSeparator = "/"
	// roleColumns são as colunas lidas por scanRole, nesta ordem.
	roleColumns = `tenant_id::text, id::text, name, permissions, created_at, updated_at`
)

// Roles implementa as portas de persistência de papel.
type Roles struct {
	pool *postgres.Pool
}

// NewRoles monta o repositório sobre pool.
func NewRoles(pool *postgres.Pool) *Roles {
	return &Roles{pool: pool}
}

// Create grava o papel. Devolve application.ErrTenantNotFound se o tenant não
// existe e application.ErrRoleNameTaken se o nome já existe nele.
func (r *Roles) Create(ctx context.Context, role domain.Role) error {
	err := postgres.InTenant(ctx, r.pool, role.TenantID.String(), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`INSERT INTO roles (tenant_id, id, name, permissions, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6)`,
			role.TenantID.String(), role.ID.String(), role.Name.String(), encodeRolePermissions(role.Permissions),
			role.CreatedAt, role.UpdatedAt,
		)
		return err
	})
	var pgErr *pgconn.PgError
	switch {
	case errors.As(err, &pgErr) && pgErr.Code == foreignKeyViolation && pgErr.ConstraintName == roleTenantConstraint:
		return application.ErrTenantNotFound
	case isRoleNameTaken(err):
		return application.ErrRoleNameTaken
	case err != nil:
		return fmt.Errorf("gravando papel %s: %w", role.ID, err)
	}
	return nil
}

func isRoleNameTaken(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == uniqueViolation && pgErr.ConstraintName == roleNameConstraint
}

// FindByID devolve o papel id do tenant. Devolve application.ErrRoleNotFound se
// ele não existe no tenant.
func (r *Roles) FindByID(ctx context.Context, tenantID domain.TenantID, id domain.RoleID) (domain.Role, error) {
	var role domain.Role
	err := postgres.InTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		var err error
		role, err = scanRole(tx.QueryRow(ctx,
			`SELECT `+roleColumns+` FROM roles WHERE tenant_id = $1 AND id = $2`, tenantID.String(), id.String()))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Role{}, application.ErrRoleNotFound
	}
	if err != nil {
		return domain.Role{}, fmt.Errorf("lendo papel %s do tenant %s: %w", id, tenantID, err)
	}
	return role, nil
}

// Update grava o nome, as permissões e o updated_at do papel, desde que o
// gravado ainda tenha updated_at igual a expectedUpdatedAt. Devolve
// application.ErrRoleNotFound, application.ErrRoleNameTaken ou, se outra
// gravação o alterou desde a leitura, application.ErrRoleConflict.
func (r *Roles) Update(ctx context.Context, role domain.Role, expectedUpdatedAt time.Time) error {
	err := postgres.InTenant(ctx, r.pool, role.TenantID.String(), func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx,
			`UPDATE roles SET name = $3, permissions = $4, updated_at = $5
			 WHERE tenant_id = $1 AND id = $2 AND updated_at = $6`,
			role.TenantID.String(), role.ID.String(), role.Name.String(), encodeRolePermissions(role.Permissions),
			role.UpdatedAt, expectedUpdatedAt,
		)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return missingRoleOrConflict(ctx, tx, role)
		}
		return nil
	})
	switch {
	case isRoleNameTaken(err):
		return application.ErrRoleNameTaken
	case errors.Is(err, application.ErrRoleNotFound):
		return application.ErrRoleNotFound
	case errors.Is(err, application.ErrRoleConflict):
		return application.ErrRoleConflict
	case err != nil:
		return fmt.Errorf("gravando papel %s: %w", role.ID, err)
	}
	return nil
}

// missingRoleOrConflict explica um Update que não achou a linha. Papéis nunca
// são apagados, então a linha que existe agora já existia no Update: o que
// falhou foi o updated_at.
func missingRoleOrConflict(ctx context.Context, tx pgx.Tx, role domain.Role) error {
	var exists bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM roles WHERE tenant_id = $1 AND id = $2)`,
		role.TenantID.String(), role.ID.String()).Scan(&exists)
	switch {
	case err != nil:
		return fmt.Errorf("conferindo papel %s: %w", role.ID, err)
	case !exists:
		return application.ErrRoleNotFound
	default:
		return application.ErrRoleConflict
	}
}

// List devolve até limit papéis do tenant com ID maior que after, em ordem de
// ID. after zero começa do primeiro.
func (r *Roles) List(ctx context.Context, tenantID domain.TenantID, after domain.RoleID, limit int) ([]domain.Role, error) {
	cursor := after.String()
	if cursor == "" {
		cursor = nilUUID
	}
	var roles []domain.Role
	err := postgres.InTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT `+roleColumns+` FROM roles WHERE tenant_id = $1 AND id > $2 ORDER BY id LIMIT $3`,
			tenantID.String(), cursor, limit)
		if err != nil {
			return err
		}
		roles, err = collectRoles(rows)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("listando papéis do tenant %s: %w", tenantID, err)
	}
	return roles, nil
}

func collectRoles(rows pgx.Rows) ([]domain.Role, error) {
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.Role, error) {
		return scanRole(row)
	})
}

func encodeRolePermissions(permissions domain.RolePermissions) []string {
	encoded := make([]string, 0, len(permissions))
	for _, item := range permissions {
		encoded = append(encoded, item.APIID.String()+rolePermissionSeparator+item.Permission.String())
	}
	return encoded
}

func decodeRolePermissions(raw []string) (domain.RolePermissions, error) {
	list := make([]domain.RolePermission, 0, len(raw))
	for _, entry := range raw {
		rawAPI, rawPermission, _ := strings.Cut(entry, rolePermissionSeparator)
		apiID, err := domain.ParseAPIID(rawAPI)
		if err != nil {
			return nil, err
		}
		permission, err := domain.NewPermission(rawPermission)
		if err != nil {
			return nil, err
		}
		list = append(list, domain.RolePermission{APIID: apiID, Permission: permission})
	}
	return domain.NewRolePermissions(list)
}

// scanRole lê as colunas de roleColumns e as valida pelo domínio, para que um
// dado corrompido no banco vire erro em vez de papel inválido.
func scanRole(row pgx.Row) (domain.Role, error) {
	var rawTenant, rawID, rawName string
	var rawPermissions []string
	var createdAt, updatedAt time.Time
	if err := row.Scan(&rawTenant, &rawID, &rawName, &rawPermissions, &createdAt, &updatedAt); err != nil {
		return domain.Role{}, err
	}

	tenantID, err := domain.ParseTenantID(rawTenant)
	if err != nil {
		return domain.Role{}, err
	}
	id, err := domain.ParseRoleID(rawID)
	if err != nil {
		return domain.Role{}, err
	}
	name, err := domain.NewName(rawName)
	if err != nil {
		return domain.Role{}, err
	}
	permissions, err := decodeRolePermissions(rawPermissions)
	if err != nil {
		return domain.Role{}, err
	}
	return domain.Role{
		ID: id, TenantID: tenantID, Name: name, Permissions: permissions,
		CreatedAt: createdAt.UTC(), UpdatedAt: updatedAt.UTC(),
	}, nil
}
