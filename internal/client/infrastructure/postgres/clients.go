// Package postgres implementa as portas de client no Postgres, com a tabela de
// migrations/00003_create_clients.sql. Todo acesso roda em postgres.InTenant:
// a política de Row-Level Security da tabela só deixa a transação enxergar e
// gravar linhas do próprio tenant (veja docs/adr/0005-multitenancy-rls.md).
package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/diegodesousas841/authenticator/internal/client/application"
	"github.com/diegodesousas841/authenticator/internal/client/domain"
	"github.com/diegodesousas841/authenticator/internal/platform/postgres"
)

const (
	// SQLSTATE de chave estrangeira sem par.
	foreignKeyViolation = "23503"
	// tenantConstraint é a chave estrangeira para tenants, traduzida em
	// ErrTenantNotFound.
	tenantConstraint = "clients_tenant_id_fkey"
	// nilUUID é menor que qualquer UUID gerado: o cursor da primeira página.
	nilUUID = "00000000-0000-0000-0000-000000000000"
	// maxSecrets é quantos segredos cabem na linha: o atual e o anterior.
	maxSecrets = 2
	// clientColumns são as colunas lidas por scanClient, nesta ordem.
	clientColumns = `tenant_id::text, id::text, name, type, grant_types, redirect_uris,
		secret_hash, previous_secret_hash, previous_secret_expires_at, allowed_scopes, default_scopes, created_at, updated_at`
	// scopeSeparator separa a API da permissão nas colunas de scopes.
	scopeSeparator = "/"
)

// Clients implementa as portas de persistência de client.
type Clients struct {
	pool *postgres.Pool
}

// NewClients monta o repositório sobre pool.
func NewClients(pool *postgres.Pool) *Clients {
	return &Clients{pool: pool}
}

// Create grava o client. Devolve application.ErrTenantNotFound se o tenant não
// existe.
func (r *Clients) Create(ctx context.Context, client domain.Client) error {
	secrets, err := toSecretColumns(client.Secrets)
	if err != nil {
		return fmt.Errorf("gravando client %s: %w", client.ID, err)
	}
	err = postgres.InTenant(ctx, r.pool, client.TenantID.String(), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`INSERT INTO clients (tenant_id, id, name, type, grant_types, redirect_uris,
			   secret_hash, previous_secret_hash, previous_secret_expires_at, allowed_scopes, default_scopes,
			   created_at, updated_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
			client.TenantID.String(), client.ID.String(), client.Name.String(), string(client.Settings.Type),
			client.Settings.Grants.Strings(), client.Settings.RedirectURIs.Strings(),
			secrets.current, secrets.previous, secrets.previousExpiresAt,
			encodeScopes(client.Scopes.Allowed), encodeScopes(client.Scopes.Default), client.CreatedAt, client.UpdatedAt,
		)
		return err
	})
	var pgErr *pgconn.PgError
	switch {
	case errors.As(err, &pgErr) && pgErr.Code == foreignKeyViolation && pgErr.ConstraintName == tenantConstraint:
		return application.ErrTenantNotFound
	case err != nil:
		return fmt.Errorf("gravando client %s: %w", client.ID, err)
	}
	return nil
}

// FindByID devolve o client id do tenant. Devolve application.ErrClientNotFound
// se ele não existe no tenant.
func (r *Clients) FindByID(ctx context.Context, tenantID domain.TenantID, id domain.ClientID) (domain.Client, error) {
	var client domain.Client
	err := postgres.InTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		var err error
		client, err = scanClient(tx.QueryRow(ctx,
			`SELECT `+clientColumns+` FROM clients WHERE tenant_id = $1 AND id = $2`, tenantID.String(), id.String()))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Client{}, application.ErrClientNotFound
	}
	if err != nil {
		return domain.Client{}, fmt.Errorf("lendo client %s do tenant %s: %w", id, tenantID, err)
	}
	return client, nil
}

// Update grava nome, redirect URIs, segredos, scopes e updated_at do client,
// desde que o gravado ainda tenha updated_at igual a expectedUpdatedAt. Tipo e
// grants não mudam. Devolve application.ErrClientNotFound se ele não existe no tenant
// e application.ErrClientConflict se outra gravação o alterou desde a leitura.
func (r *Clients) Update(ctx context.Context, client domain.Client, expectedUpdatedAt time.Time) error {
	secrets, err := toSecretColumns(client.Secrets)
	if err != nil {
		return fmt.Errorf("gravando client %s: %w", client.ID, err)
	}
	err = postgres.InTenant(ctx, r.pool, client.TenantID.String(), func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx,
			`UPDATE clients SET name = $3, redirect_uris = $4, secret_hash = $5, previous_secret_hash = $6,
			   previous_secret_expires_at = $7, allowed_scopes = $8, default_scopes = $9, updated_at = $10
			 WHERE tenant_id = $1 AND id = $2 AND updated_at = $11`,
			client.TenantID.String(), client.ID.String(), client.Name.String(), client.Settings.RedirectURIs.Strings(),
			secrets.current, secrets.previous, secrets.previousExpiresAt,
			encodeScopes(client.Scopes.Allowed), encodeScopes(client.Scopes.Default), client.UpdatedAt, expectedUpdatedAt,
		)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return missingOrConflict(ctx, tx, client)
		}
		return nil
	})
	switch {
	case errors.Is(err, application.ErrClientNotFound):
		return application.ErrClientNotFound
	case errors.Is(err, application.ErrClientConflict):
		return application.ErrClientConflict
	case err != nil:
		return fmt.Errorf("gravando client %s: %w", client.ID, err)
	}
	return nil
}

// missingOrConflict explica um Update que não achou a linha. Clients nunca são
// apagados, então a linha que existe agora já existia no Update: o que falhou
// foi o updated_at.
func missingOrConflict(ctx context.Context, tx pgx.Tx, client domain.Client) error {
	var exists bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM clients WHERE tenant_id = $1 AND id = $2)`,
		client.TenantID.String(), client.ID.String()).Scan(&exists)
	switch {
	case err != nil:
		return fmt.Errorf("conferindo client %s: %w", client.ID, err)
	case !exists:
		return application.ErrClientNotFound
	default:
		return application.ErrClientConflict
	}
}

// List devolve até limit clients do tenant com ID maior que after, em ordem de
// ID. after zero começa do primeiro.
func (r *Clients) List(ctx context.Context, tenantID domain.TenantID, after domain.ClientID, limit int) ([]domain.Client, error) {
	cursor := after.String()
	if cursor == "" {
		cursor = nilUUID
	}
	var clients []domain.Client
	err := postgres.InTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT `+clientColumns+` FROM clients WHERE tenant_id = $1 AND id > $2 ORDER BY id LIMIT $3`,
			tenantID.String(), cursor, limit)
		if err != nil {
			return err
		}
		clients, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.Client, error) {
			return scanClient(row)
		})
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("listando clients do tenant %s: %w", tenantID, err)
	}
	return clients, nil
}

// secretColumns são os segredos como colunas; nil é NULL.
type secretColumns struct {
	current           *string
	previous          *string
	previousExpiresAt *time.Time
}

// toSecretColumns separa os segredos do client: o atual primeiro e, durante o
// período de graça, o anterior. Um terceiro não teria coluna e se perderia.
func toSecretColumns(secrets []domain.Secret) (secretColumns, error) {
	var cols secretColumns
	if len(secrets) > maxSecrets {
		return cols, fmt.Errorf("client com %d segredos, o máximo é %d", len(secrets), maxSecrets)
	}
	if len(secrets) > 0 {
		current := secrets[0].Hash.Encoded()
		cols.current = &current
	}
	if len(secrets) > 1 {
		previous := secrets[1].Hash.Encoded()
		cols.previous = &previous
		cols.previousExpiresAt = &secrets[1].ExpiresAt
	}
	return cols, nil
}

// scanClient lê as colunas de clientColumns e as valida pelo domínio, para que
// um dado corrompido no banco vire erro em vez de client inválido.
func scanClient(row pgx.Row) (domain.Client, error) {
	var rawTenant, rawID, rawName, rawType string
	var grants, uris, allowed, defaults []string
	var secrets secretColumns
	var createdAt, updatedAt time.Time
	if err := row.Scan(&rawTenant, &rawID, &rawName, &rawType, &grants, &uris,
		&secrets.current, &secrets.previous, &secrets.previousExpiresAt, &allowed, &defaults, &createdAt, &updatedAt); err != nil {
		return domain.Client{}, err
	}

	tenantID, err := domain.ParseTenantID(rawTenant)
	if err != nil {
		return domain.Client{}, err
	}
	id, err := domain.ParseClientID(rawID)
	if err != nil {
		return domain.Client{}, err
	}
	name, err := domain.NewName(rawName)
	if err != nil {
		return domain.Client{}, err
	}
	settings, err := parseSettings(rawType, grants, uris)
	if err != nil {
		return domain.Client{}, err
	}
	parsedSecrets, err := secrets.parse()
	if err != nil {
		return domain.Client{}, err
	}
	scopes, err := parseClientScopes(allowed, defaults)
	if err != nil {
		return domain.Client{}, err
	}
	return domain.Client{
		ID: id, TenantID: tenantID, Name: name, Settings: settings, Secrets: parsedSecrets, Scopes: scopes,
		CreatedAt: createdAt.UTC(), UpdatedAt: updatedAt.UTC(),
	}, nil
}

func encodeScopes(scopes domain.Scopes) []string {
	encoded := make([]string, 0, len(scopes))
	for _, scope := range scopes {
		encoded = append(encoded, scope.APIID()+scopeSeparator+scope.Permission())
	}
	return encoded
}

func decodeScopes(raw []string) (domain.Scopes, error) {
	list := make([]domain.Scope, 0, len(raw))
	for _, entry := range raw {
		rawAPI, rawPermission, _ := strings.Cut(entry, scopeSeparator)
		scope, err := domain.NewScope(rawAPI, rawPermission)
		if err != nil {
			return nil, err
		}
		list = append(list, scope)
	}
	return domain.NewScopes(list)
}

func parseClientScopes(rawAllowed, rawDefaults []string) (domain.ClientScopes, error) {
	allowed, err := decodeScopes(rawAllowed)
	if err != nil {
		return domain.ClientScopes{}, err
	}
	defaults, err := decodeScopes(rawDefaults)
	if err != nil {
		return domain.ClientScopes{}, err
	}
	return domain.NewClientScopes(allowed, defaults)
}

func parseSettings(rawType string, rawGrants, rawURIs []string) (domain.Settings, error) {
	clientType, err := domain.ParseClientType(rawType)
	if err != nil {
		return domain.Settings{}, err
	}
	grants, err := domain.ParseGrantTypes(rawGrants)
	if err != nil {
		return domain.Settings{}, err
	}
	uris, err := domain.NewRedirectURIs(rawURIs)
	if err != nil {
		return domain.Settings{}, err
	}
	return domain.NewSettings(clientType, grants, uris)
}

// parse devolve os segredos das colunas, o atual primeiro.
func (cols secretColumns) parse() ([]domain.Secret, error) {
	var secrets []domain.Secret
	if cols.current != nil {
		hash, err := domain.ParseSecretHash(*cols.current)
		if err != nil {
			return nil, err
		}
		secrets = append(secrets, domain.Secret{Hash: hash})
	}
	if cols.previous != nil && cols.previousExpiresAt != nil {
		hash, err := domain.ParseSecretHash(*cols.previous)
		if err != nil {
			return nil, err
		}
		secrets = append(secrets, domain.Secret{Hash: hash, ExpiresAt: cols.previousExpiresAt.UTC()})
	}
	return secrets, nil
}
