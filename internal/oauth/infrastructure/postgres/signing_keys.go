// Package postgres implementa as portas de oauth no Postgres, com as tabelas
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

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
	"github.com/diegodesousas841/authenticator/internal/platform/postgres"
)

const (
	// SQLSTATE de chave estrangeira sem par e de valor único repetido.
	foreignKeyViolation = "23503"
	uniqueViolation     = "23505"
	// keyTenantConstraint é a chave estrangeira para tenants, traduzida em
	// ErrTenantNotFound.
	keyTenantConstraint = "signing_keys_tenant_id_fkey"
	// replacesConstraint é a unicidade da sucessora, traduzida em
	// ErrKeyRotationConflict.
	replacesConstraint = "signing_keys_replaces_key"
	// keyColumns são as colunas lidas por scanKey, nesta ordem.
	keyColumns = `tenant_id::text, id::text, algorithm, public_jwk, sealed_private_key, created_at, activates_at`
)

// SigningKeys implementa application.KeyStore.
type SigningKeys struct {
	pool *postgres.Pool
}

// NewSigningKeys monta o repositório sobre pool.
func NewSigningKeys(pool *postgres.Pool) *SigningKeys {
	return &SigningKeys{pool: pool}
}

// Create grava key como sucessora de replaces, ou como primeira chave do tenant
// se replaces for o ID zero. Devolve application.ErrKeyRotationConflict se
// outra chave já sucedeu replaces e application.ErrTenantNotFound se o tenant
// não existe.
func (r *SigningKeys) Create(ctx context.Context, key domain.SigningKey, replaces domain.KeyID) error {
	var replacesID *string
	if raw := replaces.String(); raw != "" {
		replacesID = &raw
	}
	err := postgres.InTenant(ctx, r.pool, key.TenantID.String(), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`INSERT INTO signing_keys (tenant_id, id, algorithm, public_jwk, sealed_private_key, replaces, created_at, activates_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
			key.TenantID.String(), key.ID.String(), string(key.Algorithm), string(key.PublicKey.JWK()),
			key.PrivateKey.Ciphertext(), replacesID, key.CreatedAt, key.ActivatesAt,
		)
		return err
	})
	var pgErr *pgconn.PgError
	switch {
	case errors.As(err, &pgErr) && pgErr.Code == foreignKeyViolation && pgErr.ConstraintName == keyTenantConstraint:
		return application.ErrTenantNotFound
	case errors.As(err, &pgErr) && pgErr.Code == uniqueViolation && pgErr.ConstraintName == replacesConstraint:
		return application.ErrKeyRotationConflict
	case err != nil:
		return fmt.Errorf("gravando a chave %s: %w", key.ID, err)
	}
	return nil
}

// Keys devolve todas as chaves do tenant, em ordem de ativação.
func (r *SigningKeys) Keys(ctx context.Context, tenantID domain.TenantID) ([]domain.SigningKey, error) {
	var keys []domain.SigningKey
	err := postgres.InTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT `+keyColumns+` FROM signing_keys WHERE tenant_id = $1 ORDER BY activates_at, id`, tenantID.String())
		if err != nil {
			return err
		}
		keys, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.SigningKey, error) {
			return scanKey(row)
		})
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("lendo as chaves do tenant %s: %w", tenantID, err)
	}
	return keys, nil
}

// scanKey lê as colunas de keyColumns e as valida pelo domínio, para que um
// dado corrompido no banco vire erro em vez de chave inválida.
func scanKey(row pgx.Row) (domain.SigningKey, error) {
	var rawTenant, rawID, rawAlgorithm, rawJWK string
	var sealed []byte
	var createdAt, activatesAt time.Time
	if err := row.Scan(&rawTenant, &rawID, &rawAlgorithm, &rawJWK, &sealed, &createdAt, &activatesAt); err != nil {
		return domain.SigningKey{}, err
	}

	tenantID, err := domain.ParseTenantID(rawTenant)
	if err != nil {
		return domain.SigningKey{}, err
	}
	id, err := domain.ParseKeyID(rawID)
	if err != nil {
		return domain.SigningKey{}, err
	}
	algorithm, err := domain.ParseAlgorithm(rawAlgorithm)
	if err != nil {
		return domain.SigningKey{}, err
	}
	public, err := domain.ParsePublicKey([]byte(rawJWK))
	if err != nil {
		return domain.SigningKey{}, err
	}
	private, err := domain.ParseSealedPrivateKey(sealed)
	if err != nil {
		return domain.SigningKey{}, err
	}
	return domain.SigningKey{
		ID: id, TenantID: tenantID, Algorithm: algorithm, PublicKey: public, PrivateKey: private,
		CreatedAt: createdAt.UTC(), ActivatesAt: activatesAt.UTC(),
	}, nil
}
