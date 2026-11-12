package postgres_test

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
	"github.com/diegodesousas841/authenticator/internal/platform/postgres"
	"github.com/diegodesousas841/authenticator/internal/platform/postgres/migrate"
	"github.com/diegodesousas841/authenticator/internal/platform/postgres/postgrestest"
	"github.com/diegodesousas841/authenticator/migrations"
)

const (
	tenantA       = "7c1d9e44-2f5b-4c8e-b1a7-3e9d5f2a6b02"
	tenantB       = "3a2b1c0d-9e8f-4a7b-8c6d-5e4f3a2b1c03"
	unknownTenant = "9f8e7d6c-5b4a-4c3d-8e2f-1a0b9c8d7e6f"

	keyOne   = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8d01"
	keyTwo   = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8d02"
	keyThree = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8d03"
)

// createdAt tem precisão de microssegundos, como o timestamptz do Postgres.
var createdAt = time.Date(2026, 11, 11, 12, 0, 0, 123456000, time.UTC)

// migratedAppPool devolve um pool com o papel da aplicação, sujeito à RLS, num
// banco migrado que já tem os tenants A e B.
func migratedAppPool(t *testing.T) *postgres.Pool {
	t.Helper()

	dbURL := postgrestest.URL(t)
	owner, err := postgres.Open(t.Context(), postgres.Config{URL: dbURL})
	if err != nil {
		t.Fatalf("abrindo o pool do dono: %v", err)
	}
	defer owner.Close()
	m, err := migrate.New(owner, migrations.FS, migrate.Config{})
	if err != nil {
		t.Fatalf("migrate.New: %v", err)
	}
	defer func() { _ = m.Close() }()
	if _, err := m.Up(t.Context()); err != nil {
		t.Fatalf("aplicando as migrações: %v", err)
	}
	for id, slug := range map[string]string{tenantA: "acme", tenantB: "beta"} {
		_, err := owner.Exec(t.Context(),
			`INSERT INTO tenants (id, slug, name, status, created_at, updated_at) VALUES ($1, $2, $2, 'active', now(), now())`, id, slug)
		if err != nil {
			t.Fatalf("criando o tenant %s: %v", slug, err)
		}
	}

	pool, err := postgres.Open(t.Context(), postgres.Config{URL: postgrestest.AppURL(t, dbURL)})
	if err != nil {
		t.Fatalf("abrindo o pool da aplicação: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// countAll conta as linhas de table sem filtro de tenant: só a política de RLS
// limita o resultado.
func countAll(t *testing.T, pool *postgres.Pool, tenantID, table string) int {
	t.Helper()

	var count int
	err := postgres.InTenant(t.Context(), pool, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(t.Context(), "SELECT count(*) FROM "+table).Scan(&count)
	})
	if err != nil {
		t.Fatalf("contando %s do tenant %s: %v", table, tenantID, err)
	}
	return count
}

func mustTenantID(t *testing.T, raw string) domain.TenantID {
	t.Helper()

	id, err := domain.ParseTenantID(raw)
	if err != nil {
		t.Fatalf("ParseTenantID: %v", err)
	}
	return id
}

func mustKeyID(t *testing.T, raw string) domain.KeyID {
	t.Helper()

	id, err := domain.ParseKeyID(raw)
	if err != nil {
		t.Fatalf("ParseKeyID: %v", err)
	}
	return id
}

// newKey monta uma chave do tenant que assina a partir de activatesAt. O JWK
// tem espaços e chaves fora de ordem, para provar que o banco o devolve como
// foi gravado.
func newKey(t *testing.T, tenant, id string, activatesAt time.Time) domain.SigningKey {
	t.Helper()

	public, err := domain.ParsePublicKey([]byte(`{"kty": "RSA", "kid": "` + id + `", "e": "AQAB"}`))
	if err != nil {
		t.Fatalf("ParsePublicKey: %v", err)
	}
	private, err := domain.ParseSealedPrivateKey([]byte{1, 0, 255, 42})
	if err != nil {
		t.Fatalf("ParseSealedPrivateKey: %v", err)
	}
	return domain.SigningKey{
		ID: mustKeyID(t, id), TenantID: mustTenantID(t, tenant), Algorithm: domain.AlgorithmRS256,
		PublicKey: public, PrivateKey: private, CreatedAt: createdAt, ActivatesAt: activatesAt,
	}
}
