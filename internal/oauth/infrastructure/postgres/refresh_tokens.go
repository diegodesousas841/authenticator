package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
	"github.com/diegodesousas841/authenticator/internal/platform/postgres"
)

// RefreshTokens implementa application.RefreshCreator e
// application.RefreshStore.
type RefreshTokens struct {
	pool *postgres.Pool
}

// NewRefreshTokens monta o repositório sobre pool.
func NewRefreshTokens(pool *postgres.Pool) *RefreshTokens {
	return &RefreshTokens{pool: pool}
}

// Open grava a família com o primeiro refresh e apaga as famílias vencidas do
// tenant, com os refresh delas.
func (r *RefreshTokens) Open(ctx context.Context, family domain.RefreshFamily, first domain.RefreshToken) error {
	err := postgres.InTenant(ctx, r.pool, family.TenantID.String(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM refresh_families WHERE tenant_id = $1 AND expires_at <= $2`,
			family.TenantID.String(), family.CreatedAt); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO refresh_families (tenant_id, id, client_id, user_id, resource, scope, auth_time, created_at, expires_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			family.TenantID.String(), family.ID.String(), family.ClientID, family.UserID, family.Resource.String(),
			family.Scope.String(), family.AuthTime, family.CreatedAt, family.ExpiresAt); err != nil {
			return err
		}
		return insertRefresh(ctx, tx, family.TenantID, first)
	})
	if err != nil {
		return fmt.Errorf("gravando a família de refresh %s: %w", family.ID, err)
	}
	return nil
}

// Find devolve o refresh de hash hash e a família dele. Devolve
// domain.ErrInvalidGrant se ele não existe, inclusive porque a família foi
// revogada.
func (r *RefreshTokens) Find(ctx context.Context, tenantID domain.TenantID, hash domain.TokenHash) (domain.RefreshFamily, domain.RefreshToken, error) {
	family := domain.RefreshFamily{TenantID: tenantID}
	token := domain.RefreshToken{Hash: hash}
	var rawFamily, rawResource, rawScope string
	err := postgres.InTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT f.id::text, f.client_id::text, f.user_id::text, f.resource, f.scope, f.auth_time, f.created_at, f.expires_at,
			   t.created_at, t.used
			 FROM refresh_tokens t JOIN refresh_families f ON f.tenant_id = t.tenant_id AND f.id = t.family_id
			 WHERE t.tenant_id = $1 AND t.hash = $2`,
			tenantID.String(), hash.Bytes()).Scan(&rawFamily, &family.ClientID, &family.UserID, &rawResource, &rawScope,
			&family.AuthTime, &family.CreatedAt, &family.ExpiresAt, &token.CreatedAt, &token.Used)
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return domain.RefreshFamily{}, domain.RefreshToken{}, fmt.Errorf("%w: refresh desconhecido ou revogado", domain.ErrInvalidGrant)
	case err != nil:
		return domain.RefreshFamily{}, domain.RefreshToken{}, fmt.Errorf("lendo refresh do tenant %s: %w", tenantID, err)
	}
	if family.ID, err = domain.ParseFamilyID(rawFamily); err != nil {
		return domain.RefreshFamily{}, domain.RefreshToken{}, fmt.Errorf("lendo refresh do tenant %s: %w", tenantID, err)
	}
	if family.Resource, err = domain.ParseResource([]string{rawResource}); err != nil {
		return domain.RefreshFamily{}, domain.RefreshToken{}, fmt.Errorf("lendo a família %s: %w", family.ID, err)
	}
	if family.Scope, err = domain.ParseScope(rawScope); err != nil {
		return domain.RefreshFamily{}, domain.RefreshToken{}, fmt.Errorf("lendo a família %s: %w", family.ID, err)
	}
	token.FamilyID = family.ID
	family.AuthTime, family.CreatedAt, family.ExpiresAt = family.AuthTime.UTC(), family.CreatedAt.UTC(), family.ExpiresAt.UTC()
	token.CreatedAt = token.CreatedAt.UTC()
	return family, token, nil
}

// Rotate marca used como usado e grava next, numa só transação. O UPDATE só
// muda um refresh ainda não usado: de duas trocas concorrentes, a segunda
// espera a primeira e não acha mais o que mudar, e é um reuso.
func (r *RefreshTokens) Rotate(ctx context.Context, tenantID domain.TenantID, used domain.TokenHash, next domain.RefreshToken) error {
	err := postgres.InTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE refresh_tokens SET used = true WHERE tenant_id = $1 AND hash = $2 AND NOT used`,
			tenantID.String(), used.Bytes())
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return fmt.Errorf("%w: %w", domain.ErrInvalidGrant, domain.ErrRefreshTokenReused)
		}
		return insertRefresh(ctx, tx, tenantID, next)
	})
	if err != nil {
		return fmt.Errorf("girando o refresh da família %s: %w", next.FamilyID, err)
	}
	return nil
}

// Revoke apaga a família, e a cascata apaga os refresh dela.
func (r *RefreshTokens) Revoke(ctx context.Context, tenantID domain.TenantID, id domain.FamilyID) error {
	err := postgres.InTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM refresh_families WHERE tenant_id = $1 AND id = $2`, tenantID.String(), id.String())
		return err
	})
	if err != nil {
		return fmt.Errorf("revogando a família %s: %w", id, err)
	}
	return nil
}

func insertRefresh(ctx context.Context, tx pgx.Tx, tenantID domain.TenantID, token domain.RefreshToken) error {
	_, err := tx.Exec(ctx, `INSERT INTO refresh_tokens (tenant_id, hash, family_id, created_at, used) VALUES ($1, $2, $3, $4, $5)`,
		tenantID.String(), token.Hash.Bytes(), token.FamilyID.String(), token.CreatedAt, token.Used)
	return err
}
