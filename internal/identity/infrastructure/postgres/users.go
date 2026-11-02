// Package postgres implementa as portas de usuário no Postgres, com a tabela
// de migrations/00002_create_users.sql. Todo acesso roda em postgres.InTenant:
// a política de Row-Level Security da tabela só deixa a transação enxergar e
// gravar linhas do próprio tenant (veja docs/adr/0005-multitenancy-rls.md).
package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/diegodesousas841/authenticator/internal/identity/application"
	"github.com/diegodesousas841/authenticator/internal/identity/domain"
	"github.com/diegodesousas841/authenticator/internal/platform/postgres"
)

const (
	// SQLSTATEs de chave única repetida e de chave estrangeira sem par.
	uniqueViolation     = "23505"
	foreignKeyViolation = "23503"
	// emailConstraint é a restrição de e-mail único no tenant, traduzida em
	// ErrEmailTaken.
	emailConstraint = "users_email_key"
	// tenantConstraint é a chave estrangeira para tenants, traduzida em
	// ErrTenantNotFound.
	tenantConstraint = "users_tenant_id_fkey"
	// nilUUID é menor que qualquer UUID gerado: o cursor da primeira página.
	nilUUID = "00000000-0000-0000-0000-000000000000"
	// userColumns são as colunas lidas por scanUser, nesta ordem.
	userColumns = "tenant_id::text, id::text, email, name, password_hash, created_at, updated_at"
)

// Users implementa as portas de persistência de usuário.
type Users struct {
	pool *postgres.Pool
}

// NewUsers monta o repositório sobre pool.
func NewUsers(pool *postgres.Pool) *Users {
	return &Users{pool: pool}
}

// Create grava o usuário. Devolve application.ErrEmailTaken se o e-mail já
// existe no tenant e application.ErrTenantNotFound se o tenant não existe.
func (r *Users) Create(ctx context.Context, user domain.User) error {
	err := postgres.InTenant(ctx, r.pool, user.TenantID.String(), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`INSERT INTO users (tenant_id, id, email, name, password_hash, created_at, updated_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7)`,
			user.TenantID.String(), user.ID.String(), user.Email.String(), user.Name.String(),
			user.PasswordHash.Encoded(), user.CreatedAt, user.UpdatedAt,
		)
		return err
	})
	var pgErr *pgconn.PgError
	switch {
	case errors.As(err, &pgErr) && pgErr.Code == uniqueViolation && pgErr.ConstraintName == emailConstraint:
		return application.ErrEmailTaken
	case errors.As(err, &pgErr) && pgErr.Code == foreignKeyViolation && pgErr.ConstraintName == tenantConstraint:
		return application.ErrTenantNotFound
	case err != nil:
		return fmt.Errorf("gravando usuário %s: %w", user.ID, err)
	}
	return nil
}

// FindByID devolve o usuário id do tenant. Devolve application.ErrUserNotFound
// se ele não existe no tenant.
func (r *Users) FindByID(ctx context.Context, tenantID domain.TenantID, id domain.UserID) (domain.User, error) {
	return r.findOne(ctx, tenantID, `SELECT `+userColumns+` FROM users WHERE tenant_id = $1 AND id = $2`, id.String())
}

// FindByEmail devolve o usuário do tenant com email. Devolve
// application.ErrUserNotFound se ele não existe no tenant.
func (r *Users) FindByEmail(ctx context.Context, tenantID domain.TenantID, email domain.Email) (domain.User, error) {
	return r.findOne(ctx, tenantID, `SELECT `+userColumns+` FROM users WHERE tenant_id = $1 AND email = $2`, email.String())
}

// List devolve até limit usuários do tenant com ID maior que after, em ordem
// de ID. after zero começa do primeiro.
func (r *Users) List(ctx context.Context, tenantID domain.TenantID, after domain.UserID, limit int) ([]domain.User, error) {
	cursor := after.String()
	if cursor == "" {
		cursor = nilUUID
	}
	var users []domain.User
	err := postgres.InTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT `+userColumns+` FROM users WHERE tenant_id = $1 AND id > $2 ORDER BY id LIMIT $3`,
			tenantID.String(), cursor, limit)
		if err != nil {
			return err
		}
		users, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.User, error) {
			return scanUser(row)
		})
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("listando usuários do tenant %s: %w", tenantID, err)
	}
	return users, nil
}

func (r *Users) findOne(ctx context.Context, tenantID domain.TenantID, query, key string) (domain.User, error) {
	var user domain.User
	err := postgres.InTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		var err error
		user, err = scanUser(tx.QueryRow(ctx, query, tenantID.String(), key))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.User{}, application.ErrUserNotFound
	}
	if err != nil {
		return domain.User{}, fmt.Errorf("lendo usuário do tenant %s: %w", tenantID, err)
	}
	return user, nil
}

// scanUser lê as colunas de userColumns e as valida pelo domínio, para que um
// dado corrompido no banco vire erro em vez de usuário inválido.
func scanUser(row pgx.Row) (domain.User, error) {
	var rawTenant, rawID, rawEmail, rawName, rawHash string
	var createdAt, updatedAt time.Time
	if err := row.Scan(&rawTenant, &rawID, &rawEmail, &rawName, &rawHash, &createdAt, &updatedAt); err != nil {
		return domain.User{}, err
	}

	tenantID, err := domain.ParseTenantID(rawTenant)
	if err != nil {
		return domain.User{}, err
	}
	id, err := domain.ParseUserID(rawID)
	if err != nil {
		return domain.User{}, err
	}
	email, err := domain.NewEmail(rawEmail)
	if err != nil {
		return domain.User{}, err
	}
	name, err := domain.NewName(rawName)
	if err != nil {
		return domain.User{}, err
	}
	hash, err := domain.ParsePasswordHash(rawHash)
	if err != nil {
		return domain.User{}, err
	}
	return domain.User{
		ID: id, TenantID: tenantID, Email: email, Name: name, PasswordHash: hash,
		CreatedAt: createdAt.UTC(), UpdatedAt: updatedAt.UTC(),
	}, nil
}
