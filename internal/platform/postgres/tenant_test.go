package postgres_test

import (
	"context"
	"errors"
	"net/url"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/diegodesousas841/authenticator/internal/platform/postgres"
	"github.com/diegodesousas841/authenticator/internal/platform/postgres/postgrestest"
)

const (
	tenantA = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a01"
	tenantB = "7c1d9e44-2f5b-4c8e-b1a7-3e9d5f2a6b02"
)

// itemsSchema é uma tabela de tenant com a política do ADR 0005. O GRANT a
// PUBLIC evita que o teste dependa do nome do papel da aplicação.
const itemsSchema = `
CREATE TABLE items (tenant_id uuid NOT NULL, name text NOT NULL);
ALTER TABLE items ENABLE ROW LEVEL SECURITY;
ALTER TABLE items FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON items
  USING (tenant_id = (SELECT nullif(current_setting('app.tenant_id', true), '')::uuid))
  WITH CHECK (tenant_id = (SELECT nullif(current_setting('app.tenant_id', true), '')::uuid));
GRANT SELECT, INSERT, UPDATE, DELETE ON items TO PUBLIC;`

func TestInTenantIsolatesTenants(t *testing.T) {
	t.Parallel()

	pool := openAppPool(t)
	insertItem(t, pool, tenantA, "do A")

	if got := countItems(t, pool, tenantA); got != 1 {
		t.Errorf("tenant A enxerga %d itens, quer 1", got)
	}
	if got := countItems(t, pool, tenantB); got != 0 {
		t.Errorf("tenant B enxerga %d itens do A, quer 0", got)
	}
}

func TestInTenantRejectsRowOfAnotherTenant(t *testing.T) {
	t.Parallel()

	pool := openAppPool(t)
	err := postgres.InTenant(t.Context(), pool, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), "INSERT INTO items (tenant_id, name) VALUES ($1, 'intruso')", tenantB)
		return err
	})
	if err == nil {
		t.Fatal("tenant A gravou uma linha do tenant B")
	}
	if got := countItems(t, pool, tenantB); got != 0 {
		t.Errorf("tenant B tem %d itens, quer 0", got)
	}
}

// Com uma conexão só no pool, a consulta de fora reusa a conexão da transação
// anterior: prova que o tenant não sobrevive à transação e que, sem tenant,
// nenhuma linha passa.
func TestQueryOutsideTenantSeesNothing(t *testing.T) {
	t.Parallel()

	pool := openAppPool(t)
	insertItem(t, pool, tenantA, "do A")

	var count int
	if err := pool.QueryRow(t.Context(), "SELECT count(*) FROM items").Scan(&count); err != nil {
		t.Fatalf("consultando fora de InTenant: %v", err)
	}
	if count != 0 {
		t.Errorf("fora de InTenant, a consulta enxerga %d itens, quer 0", count)
	}
}

func TestInTenantRollsBackWhenFnFails(t *testing.T) {
	t.Parallel()

	pool := openAppPool(t)
	errFn := errors.New("falha do adaptador")
	err := postgres.InTenant(t.Context(), pool, tenantA, func(tx pgx.Tx) error {
		if _, err := tx.Exec(t.Context(), "INSERT INTO items (tenant_id, name) VALUES ($1, 'desfeito')", tenantA); err != nil {
			t.Fatalf("inserindo: %v", err)
		}
		return errFn
	})
	if !errors.Is(err, errFn) {
		t.Errorf("InTenant = %v, quer o erro da função", err)
	}
	if got := countItems(t, pool, tenantA); got != 0 {
		t.Errorf("tenant A tem %d itens depois do rollback, quer 0", got)
	}
}

func TestInTenantRequiresTenant(t *testing.T) {
	t.Parallel()

	called := false
	err := postgres.InTenant(context.Background(), nil, "", func(pgx.Tx) error {
		called = true
		return nil
	})
	if !errors.Is(err, postgres.ErrNoTenant) || called {
		t.Errorf("InTenant sem tenant = %v, chamou a função: %v; quer ErrNoTenant sem chamar", err, called)
	}
}

// openAppPool cria a tabela items com o papel dono e devolve um pool de uma
// conexão só, com o papel da aplicação.
func openAppPool(t *testing.T) *postgres.Pool {
	t.Helper()

	dbURL := postgrestest.URL(t)
	owner, err := postgres.Open(t.Context(), postgres.Config{URL: dbURL})
	if err != nil {
		t.Fatalf("abrindo o pool do dono: %v", err)
	}
	defer owner.Close()
	if _, err := owner.Exec(t.Context(), itemsSchema); err != nil {
		t.Fatalf("criando a tabela items: %v", err)
	}

	appURL, err := url.Parse(postgrestest.AppURL(t, dbURL))
	if err != nil {
		t.Fatalf("URL da aplicação inválida: %v", err)
	}
	query := appURL.Query()
	query.Set("pool_max_conns", "1")
	appURL.RawQuery = query.Encode()

	pool, err := postgres.Open(t.Context(), postgres.Config{URL: appURL.String()})
	if err != nil {
		t.Fatalf("abrindo o pool da aplicação: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func insertItem(t *testing.T, pool *postgres.Pool, tenantID, name string) {
	t.Helper()

	err := postgres.InTenant(t.Context(), pool, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), "INSERT INTO items (tenant_id, name) VALUES ($1, $2)", tenantID, name)
		return err
	})
	if err != nil {
		t.Fatalf("inserindo item do tenant %s: %v", tenantID, err)
	}
}

func countItems(t *testing.T, pool *postgres.Pool, tenantID string) int {
	t.Helper()

	var count int
	err := postgres.InTenant(t.Context(), pool, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(t.Context(), "SELECT count(*) FROM items").Scan(&count)
	})
	if err != nil {
		t.Fatalf("contando itens do tenant %s: %v", tenantID, err)
	}
	return count
}
