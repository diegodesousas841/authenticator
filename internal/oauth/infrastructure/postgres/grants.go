package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
	"github.com/diegodesousas841/authenticator/internal/platform/postgres"
)

// LoginSessions implementa application.SessionFinder e
// application.SessionCreator.
type LoginSessions struct {
	pool *postgres.Pool
}

// NewLoginSessions monta o repositório sobre pool.
func NewLoginSessions(pool *postgres.Pool) *LoginSessions {
	return &LoginSessions{pool: pool}
}

// Create grava a sessão e apaga as vencidas do tenant.
func (r *LoginSessions) Create(ctx context.Context, session domain.LoginSession) error {
	err := postgres.InTenant(ctx, r.pool, session.TenantID.String(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM login_sessions WHERE tenant_id = $1 AND expires_at <= $2`,
			session.TenantID.String(), session.AuthTime); err != nil {
			return err
		}
		_, err := tx.Exec(ctx,
			`INSERT INTO login_sessions (tenant_id, hash, user_id, auth_time, expires_at) VALUES ($1, $2, $3, $4, $5)`,
			session.TenantID.String(), session.Hash.Bytes(), session.UserID, session.AuthTime, session.ExpiresAt)
		return err
	})
	if err != nil {
		return fmt.Errorf("gravando a sessão de %s: %w", session.UserID, err)
	}
	return nil
}

// Find devolve a sessão do cookie de hash hash. Devolve
// application.ErrLoginSessionNotFound se não há.
func (r *LoginSessions) Find(ctx context.Context, tenantID domain.TenantID, hash domain.TokenHash) (domain.LoginSession, error) {
	session := domain.LoginSession{TenantID: tenantID, Hash: hash}
	err := postgres.InTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT user_id::text, auth_time, expires_at FROM login_sessions WHERE tenant_id = $1 AND hash = $2`,
			tenantID.String(), hash.Bytes()).Scan(&session.UserID, &session.AuthTime, &session.ExpiresAt)
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return domain.LoginSession{}, application.ErrLoginSessionNotFound
	case err != nil:
		return domain.LoginSession{}, fmt.Errorf("lendo sessão do tenant %s: %w", tenantID, err)
	}
	session.AuthTime, session.ExpiresAt = session.AuthTime.UTC(), session.ExpiresAt.UTC()
	return session, nil
}

// Consents implementa application.ConsentStore.
type Consents struct {
	pool *postgres.Pool
}

// NewConsents monta o repositório sobre pool.
func NewConsents(pool *postgres.Pool) *Consents {
	return &Consents{pool: pool}
}

// Find devolve o consentimento do usuário ao client na API. Devolve
// application.ErrConsentNotFound se não há.
func (r *Consents) Find(ctx context.Context, tenantID domain.TenantID, userID, clientID string, resource domain.Resource) (domain.Consent, error) {
	consent := domain.Consent{TenantID: tenantID, UserID: userID, ClientID: clientID, Resource: resource}
	var rawScope string
	err := postgres.InTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT scope, updated_at FROM consents WHERE tenant_id = $1 AND user_id = $2 AND client_id = $3 AND resource = $4`,
			tenantID.String(), userID, clientID, resource.String()).Scan(&rawScope, &consent.UpdatedAt)
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return domain.Consent{}, application.ErrConsentNotFound
	case err != nil:
		return domain.Consent{}, fmt.Errorf("lendo consentimento de %s: %w", userID, err)
	}
	if consent.Scope, err = domain.ParseScope(rawScope); err != nil {
		return domain.Consent{}, fmt.Errorf("lendo consentimento de %s: %w", userID, err)
	}
	consent.UpdatedAt = consent.UpdatedAt.UTC()
	return consent, nil
}

// Save grava o consentimento por cima do mesmo usuário, client e API, ou como
// um novo.
func (r *Consents) Save(ctx context.Context, consent domain.Consent) error {
	err := postgres.InTenant(ctx, r.pool, consent.TenantID.String(), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`INSERT INTO consents (tenant_id, user_id, client_id, resource, scope, updated_at) VALUES ($1, $2, $3, $4, $5, $6)
			 ON CONFLICT (tenant_id, user_id, client_id, resource) DO UPDATE SET scope = excluded.scope, updated_at = excluded.updated_at`,
			consent.TenantID.String(), consent.UserID, consent.ClientID, consent.Resource.String(), consent.Scope.String(), consent.UpdatedAt)
		return err
	})
	if err != nil {
		return fmt.Errorf("gravando consentimento de %s: %w", consent.UserID, err)
	}
	return nil
}

// AuthorizationCodes implementa application.CodeCreator e
// application.CodeConsumer.
type AuthorizationCodes struct {
	pool *postgres.Pool
}

// NewAuthorizationCodes monta o repositório sobre pool.
func NewAuthorizationCodes(pool *postgres.Pool) *AuthorizationCodes {
	return &AuthorizationCodes{pool: pool}
}

// Create grava o código e apaga os vencidos do tenant.
func (r *AuthorizationCodes) Create(ctx context.Context, code domain.AuthorizationCode) error {
	issuedAt := code.ExpiresAt.Add(-domain.AuthorizationCodeLifetime)
	err := postgres.InTenant(ctx, r.pool, code.TenantID.String(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM authorization_codes WHERE tenant_id = $1 AND expires_at <= $2`,
			code.TenantID.String(), issuedAt); err != nil {
			return err
		}
		_, err := tx.Exec(ctx,
			`INSERT INTO authorization_codes
			   (tenant_id, hash, client_id, user_id, redirect_uri, resource, scope, code_challenge, auth_time, expires_at, nonce)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
			code.TenantID.String(), code.Hash.Bytes(), code.ClientID, code.UserID, code.RedirectURI.String(), code.Resource.String(),
			code.Scope.String(), code.CodeChallenge.String(), code.AuthTime, code.ExpiresAt, code.Nonce.String())
		return err
	})
	if err != nil {
		return fmt.Errorf("gravando código do client %s: %w", code.ClientID, err)
	}
	return nil
}

// Consume apaga e devolve o código numa só instrução, para que duas trocas
// concorrentes não recebam o mesmo código. Devolve domain.ErrInvalidGrant se
// ele não existe ou já foi usado.
func (r *AuthorizationCodes) Consume(ctx context.Context, tenantID domain.TenantID, hash domain.TokenHash) (domain.AuthorizationCode, error) {
	code := domain.AuthorizationCode{TenantID: tenantID, Hash: hash}
	var rawRedirect, rawResource, rawScope, rawChallenge, rawNonce string
	err := postgres.InTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`DELETE FROM authorization_codes WHERE tenant_id = $1 AND hash = $2
			 RETURNING client_id::text, user_id::text, redirect_uri, resource, scope, code_challenge, auth_time, expires_at, nonce`,
			tenantID.String(), hash.Bytes()).Scan(&code.ClientID, &code.UserID, &rawRedirect, &rawResource, &rawScope, &rawChallenge,
			&code.AuthTime, &code.ExpiresAt, &rawNonce)
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return domain.AuthorizationCode{}, fmt.Errorf("%w: código desconhecido ou já usado", domain.ErrInvalidGrant)
	case err != nil:
		return domain.AuthorizationCode{}, fmt.Errorf("resgatando código do tenant %s: %w", tenantID, err)
	}
	params, err := parseParams(code.ClientID, rawRedirect, rawScope, rawResource, "", rawChallenge, rawNonce)
	if err != nil {
		return domain.AuthorizationCode{}, fmt.Errorf("lendo código do tenant %s: %w", tenantID, err)
	}
	code.RedirectURI, code.Resource, code.Scope, code.CodeChallenge = params.RedirectURI, params.Resource, params.Scope, params.CodeChallenge
	code.Nonce = params.Nonce
	code.AuthTime, code.ExpiresAt = code.AuthTime.UTC(), code.ExpiresAt.UTC()
	return code, nil
}
