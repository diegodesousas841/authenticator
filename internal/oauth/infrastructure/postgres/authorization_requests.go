package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
	"github.com/diegodesousas841/authenticator/internal/platform/postgres"
)

// requestColumns são as colunas lidas por scanRequest, nesta ordem.
const requestColumns = `tenant_id::text, id::text, client_id::text, redirect_uri, scope, resource, state, code_challenge,
	binding_hash, stage, challenge_hash, verifier_hash, user_id::text, auth_time, granted_scope, consented, created_at, expires_at, nonce`

// AuthorizationRequests implementa as portas de pedidos de autorização:
// application.RequestSaver, application.PendingRequests e
// application.ResumableRequests.
type AuthorizationRequests struct {
	pool *postgres.Pool
}

// NewAuthorizationRequests monta o repositório sobre pool.
func NewAuthorizationRequests(pool *postgres.Pool) *AuthorizationRequests {
	return &AuthorizationRequests{pool: pool}
}

// Create grava um pedido novo e apaga os vencidos do tenant, para que a tabela
// não cresça sem um worker.
func (r *AuthorizationRequests) Create(ctx context.Context, req domain.AuthorizationRequest) error {
	err := postgres.InTenant(ctx, r.pool, req.TenantID.String(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM authorization_requests WHERE tenant_id = $1 AND expires_at <= $2`,
			req.TenantID.String(), req.CreatedAt); err != nil {
			return err
		}
		_, err := tx.Exec(ctx,
			`INSERT INTO authorization_requests (tenant_id, id, client_id, redirect_uri, scope, resource, state, code_challenge,
			   binding_hash, stage, challenge_hash, verifier_hash, user_id, auth_time, granted_scope, consented, created_at, expires_at, nonce)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)`,
			req.TenantID.String(), req.ID.String(), req.Params.ClientID, req.Params.RedirectURI.String(), req.Params.Scope.String(),
			req.Params.Resource.String(), req.Params.State.String(), req.Params.CodeChallenge.String(), req.Binding.Bytes(),
			string(req.Stage), nullableHash(req.Challenge), nullableHash(req.Verifier), nullableText(req.UserID),
			nullableTime(req.AuthTime), req.Granted.String(), req.Consented, req.CreatedAt, req.ExpiresAt, req.Params.Nonce.String(),
		)
		return err
	})
	if err != nil {
		return fmt.Errorf("gravando o pedido %s: %w", req.ID, err)
	}
	return nil
}

// FindByChallenge devolve o pedido do desafio. Devolve
// domain.ErrAuthorizationRequestNotFound se não há.
func (r *AuthorizationRequests) FindByChallenge(ctx context.Context, tenantID domain.TenantID, challenge domain.TokenHash) (domain.AuthorizationRequest, error) {
	return r.findBy(ctx, tenantID, "challenge_hash", challenge)
}

// FindByVerifier devolve o pedido do verificador. Devolve
// domain.ErrAuthorizationRequestNotFound se não há.
func (r *AuthorizationRequests) FindByVerifier(ctx context.Context, tenantID domain.TenantID, verifier domain.TokenHash) (domain.AuthorizationRequest, error) {
	return r.findBy(ctx, tenantID, "verifier_hash", verifier)
}

// findBy lê o pedido pela coluna de hash column, que é sempre uma constante
// deste arquivo.
func (r *AuthorizationRequests) findBy(ctx context.Context, tenantID domain.TenantID, column string, hash domain.TokenHash) (domain.AuthorizationRequest, error) {
	var req domain.AuthorizationRequest
	err := postgres.InTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `SELECT `+requestColumns+` FROM authorization_requests WHERE tenant_id = $1 AND `+column+` = $2`,
			tenantID.String(), hash.Bytes())
		var err error
		req, err = scanRequest(row)
		return err
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return domain.AuthorizationRequest{}, domain.ErrAuthorizationRequestNotFound
	case err != nil:
		return domain.AuthorizationRequest{}, fmt.Errorf("lendo pedido do tenant %s: %w", tenantID, err)
	}
	return req, nil
}

// Update grava o passo, os tokens e o que o pedido aprendeu, desde que o
// gravado ainda esteja no passo expected. Devolve
// domain.ErrAuthorizationRequestNotFound se não está.
func (r *AuthorizationRequests) Update(ctx context.Context, req domain.AuthorizationRequest, expected domain.AuthorizationStage) error {
	var updated int64
	err := postgres.InTenant(ctx, r.pool, req.TenantID.String(), func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx,
			`UPDATE authorization_requests SET stage = $3, challenge_hash = $4, verifier_hash = $5, user_id = $6, auth_time = $7,
			   granted_scope = $8, consented = $9
			 WHERE tenant_id = $1 AND id = $2 AND stage = $10`,
			req.TenantID.String(), req.ID.String(), string(req.Stage), nullableHash(req.Challenge), nullableHash(req.Verifier),
			nullableText(req.UserID), nullableTime(req.AuthTime), req.Granted.String(), req.Consented, string(expected),
		)
		updated = tag.RowsAffected()
		return err
	})
	if err != nil {
		return fmt.Errorf("atualizando o pedido %s: %w", req.ID, err)
	}
	if updated == 0 {
		return fmt.Errorf("%w: pedido %s fora do passo %s", domain.ErrAuthorizationRequestNotFound, req.ID, expected)
	}
	return nil
}

// Complete apaga o pedido, desde que ainda esteja no passo expected. Devolve
// domain.ErrAuthorizationRequestNotFound se não está.
func (r *AuthorizationRequests) Complete(ctx context.Context, tenantID domain.TenantID, id domain.RequestID, expected domain.AuthorizationStage) error {
	var deleted int64
	err := postgres.InTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM authorization_requests WHERE tenant_id = $1 AND id = $2 AND stage = $3`,
			tenantID.String(), id.String(), string(expected))
		deleted = tag.RowsAffected()
		return err
	})
	if err != nil {
		return fmt.Errorf("apagando o pedido %s: %w", id, err)
	}
	if deleted == 0 {
		return fmt.Errorf("%w: pedido %s fora do passo %s", domain.ErrAuthorizationRequestNotFound, id, expected)
	}
	return nil
}

// scanRequest lê as colunas de requestColumns e as valida pelo domínio, para
// que um dado corrompido no banco vire erro em vez de pedido inválido.
func scanRequest(row pgx.Row) (domain.AuthorizationRequest, error) {
	var rawTenant, rawID, clientID, rawRedirect, rawScope, rawResource, rawState, rawChallenge, stage, rawGranted, rawNonce string
	var binding, challenge, verifier []byte
	var userID *string
	var authTime *time.Time
	var req domain.AuthorizationRequest
	if err := row.Scan(&rawTenant, &rawID, &clientID, &rawRedirect, &rawScope, &rawResource, &rawState, &rawChallenge,
		&binding, &stage, &challenge, &verifier, &userID, &authTime, &rawGranted, &req.Consented, &req.CreatedAt, &req.ExpiresAt, &rawNonce); err != nil {
		return domain.AuthorizationRequest{}, err
	}

	var err error
	if req.TenantID, err = domain.ParseTenantID(rawTenant); err != nil {
		return domain.AuthorizationRequest{}, err
	}
	if req.ID, err = domain.ParseRequestID(rawID); err != nil {
		return domain.AuthorizationRequest{}, err
	}
	if req.Params, err = parseParams(clientID, rawRedirect, rawScope, rawResource, rawState, rawChallenge, rawNonce); err != nil {
		return domain.AuthorizationRequest{}, err
	}
	if req.Binding, err = domain.ParseTokenHash(binding); err != nil {
		return domain.AuthorizationRequest{}, err
	}
	if req.Challenge, err = parseNullableHash(challenge); err != nil {
		return domain.AuthorizationRequest{}, err
	}
	if req.Verifier, err = parseNullableHash(verifier); err != nil {
		return domain.AuthorizationRequest{}, err
	}
	if req.Granted, err = domain.ParseScope(rawGranted); err != nil {
		return domain.AuthorizationRequest{}, err
	}
	req.Stage = domain.AuthorizationStage(stage)
	if userID != nil {
		req.UserID = *userID
	}
	if authTime != nil {
		req.AuthTime = authTime.UTC()
	}
	req.CreatedAt, req.ExpiresAt = req.CreatedAt.UTC(), req.ExpiresAt.UTC()
	return req, nil
}

// parseParams revalida os parâmetros gravados do /authorize.
func parseParams(clientID, rawRedirect, rawScope, rawResource, rawState, rawChallenge, rawNonce string) (domain.AuthorizationParams, error) {
	redirect, err := domain.MatchRedirectURI([]string{rawRedirect}, rawRedirect)
	if err != nil {
		return domain.AuthorizationParams{}, err
	}
	scope, err := domain.ParseScope(rawScope)
	if err != nil {
		return domain.AuthorizationParams{}, err
	}
	resource, err := domain.ParseResource([]string{rawResource})
	if err != nil {
		return domain.AuthorizationParams{}, err
	}
	state, err := domain.ParseState(rawState)
	if err != nil {
		return domain.AuthorizationParams{}, err
	}
	challenge, err := domain.ParseCodeChallenge(rawChallenge, "S256")
	if err != nil {
		return domain.AuthorizationParams{}, err
	}
	nonce, err := domain.ParseNonce(rawNonce)
	if err != nil {
		return domain.AuthorizationParams{}, err
	}
	return domain.AuthorizationParams{
		ClientID: clientID, RedirectURI: redirect, Scope: scope, Resource: resource, State: state, CodeChallenge: challenge, Nonce: nonce,
	}, nil
}

// nullableHash grava o hash zero, de um token que não existe, como NULL.
func nullableHash(hash domain.TokenHash) []byte {
	if hash.IsZero() {
		return nil
	}
	return hash.Bytes()
}

func parseNullableHash(raw []byte) (domain.TokenHash, error) {
	if raw == nil {
		return domain.TokenHash{}, nil
	}
	return domain.ParseTokenHash(raw)
}

func nullableText(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func nullableTime(value time.Time) *time.Time {
	if value.IsZero() {
		return nil
	}
	return &value
}
