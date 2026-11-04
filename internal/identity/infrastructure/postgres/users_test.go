package postgres_test

import (
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/diegodesousas841/authenticator/internal/identity/application"
	"github.com/diegodesousas841/authenticator/internal/identity/domain"
	userpg "github.com/diegodesousas841/authenticator/internal/identity/infrastructure/postgres"
	"github.com/diegodesousas841/authenticator/internal/platform/postgres"
	"github.com/diegodesousas841/authenticator/internal/platform/postgres/migrate"
	"github.com/diegodesousas841/authenticator/internal/platform/postgres/postgrestest"
	"github.com/diegodesousas841/authenticator/migrations"
)

const (
	tenantA       = "7c1d9e44-2f5b-4c8e-b1a7-3e9d5f2a6b02"
	tenantB       = "3a2b1c0d-9e8f-4a7b-8c6d-5e4f3a2b1c03"
	unknownTenant = "9f8e7d6c-5b4a-4c3d-8e2f-1a0b9c8d7e6f"

	anaID  = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a01"
	beaID  = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a02"
	caioID = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a03"
)

// createdAt tem precisão de microssegundos, como o timestamptz do Postgres.
var createdAt = time.Date(2026, 11, 2, 12, 0, 0, 123456000, time.UTC)

func TestUsersCreateAndFind(t *testing.T) {
	t.Parallel()

	users := userpg.NewUsers(migratedAppPool(t))
	ana := newUser(t, tenantA, anaID, "ana@acme.com")
	if err := users.Create(t.Context(), ana); err != nil {
		t.Fatalf("Create: %v", err)
	}

	if got, err := users.FindByID(t.Context(), ana.TenantID, ana.ID); err != nil || got != ana {
		t.Errorf("FindByID = %+v, %v; quer %+v", got, err, ana)
	}
	if got, err := users.FindByEmail(t.Context(), ana.TenantID, ana.Email); err != nil || got != ana {
		t.Errorf("FindByEmail = %+v, %v; quer %+v", got, err, ana)
	}
}

// O e-mail é único dentro do tenant, não entre tenants.
func TestUsersCreateRejectsEmailTakenInSameTenant(t *testing.T) {
	t.Parallel()

	users := userpg.NewUsers(migratedAppPool(t))
	if err := users.Create(t.Context(), newUser(t, tenantA, anaID, "ana@acme.com")); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := users.Create(t.Context(), newUser(t, tenantA, beaID, "ana@acme.com")); !errors.Is(err, application.ErrEmailTaken) {
		t.Errorf("Create no mesmo tenant = %v, quer ErrEmailTaken", err)
	}
	if err := users.Create(t.Context(), newUser(t, tenantB, beaID, "ana@acme.com")); err != nil {
		t.Errorf("Create em outro tenant = %v, quer sucesso", err)
	}
}

func TestUsersCreateRejectsUnknownTenant(t *testing.T) {
	t.Parallel()

	users := userpg.NewUsers(migratedAppPool(t))
	if err := users.Create(t.Context(), newUser(t, unknownTenant, anaID, "ana@acme.com")); !errors.Is(err, application.ErrTenantNotFound) {
		t.Errorf("Create = %v, quer ErrTenantNotFound", err)
	}
}

func TestUsersReportUnknownUser(t *testing.T) {
	t.Parallel()

	users := userpg.NewUsers(migratedAppPool(t))
	unknown := newUser(t, tenantA, anaID, "ana@acme.com")

	if _, err := users.FindByID(t.Context(), unknown.TenantID, unknown.ID); !errors.Is(err, application.ErrUserNotFound) {
		t.Errorf("FindByID = %v, quer ErrUserNotFound", err)
	}
	if _, err := users.FindByEmail(t.Context(), unknown.TenantID, unknown.Email); !errors.Is(err, application.ErrUserNotFound) {
		t.Errorf("FindByEmail = %v, quer ErrUserNotFound", err)
	}
}

// O repositório não enxerga usuários de outro tenant, e a política de RLS da
// tabela garante isso mesmo numa consulta sem filtro de tenant.
func TestUsersAreIsolatedByTenant(t *testing.T) {
	t.Parallel()

	pool := migratedAppPool(t)
	users := userpg.NewUsers(pool)
	ana := newUser(t, tenantA, anaID, "ana@acme.com")
	if err := users.Create(t.Context(), ana); err != nil {
		t.Fatalf("Create: %v", err)
	}
	other := mustTenantID(t, tenantB)

	if _, err := users.FindByID(t.Context(), other, ana.ID); !errors.Is(err, application.ErrUserNotFound) {
		t.Errorf("FindByID pelo tenant B = %v, quer ErrUserNotFound", err)
	}
	if _, err := users.FindByEmail(t.Context(), other, ana.Email); !errors.Is(err, application.ErrUserNotFound) {
		t.Errorf("FindByEmail pelo tenant B = %v, quer ErrUserNotFound", err)
	}
	if page, err := users.List(t.Context(), other, domain.UserID{}, 10); err != nil || len(page) != 0 {
		t.Errorf("List pelo tenant B = %+v, %v; quer vazia", page, err)
	}
	for tenant, want := range map[string]int{tenantA: 1, tenantB: 0} {
		if got := countAllUsers(t, pool, tenant); got != want {
			t.Errorf("SELECT sem filtro no tenant %s enxerga %d usuários, quer %d", tenant, got, want)
		}
	}
}

func TestUsersListPagesByID(t *testing.T) {
	t.Parallel()

	users := userpg.NewUsers(migratedAppPool(t))
	for id, email := range map[string]string{caioID: "caio@acme.com", anaID: "ana@acme.com", beaID: "bea@acme.com"} {
		if err := users.Create(t.Context(), newUser(t, tenantA, id, email)); err != nil {
			t.Fatalf("Create(%s): %v", email, err)
		}
	}
	tenant := mustTenantID(t, tenantA)

	first, err := users.List(t.Context(), tenant, domain.UserID{}, 2)
	if err != nil || len(first) != 2 || first[0].ID.String() != anaID || first[1].ID.String() != beaID {
		t.Fatalf("List(início, 2) = %+v, %v; quer ana e bea", first, err)
	}
	rest, err := users.List(t.Context(), tenant, first[1].ID, 2)
	if err != nil || len(rest) != 1 || rest[0].ID.String() != caioID {
		t.Errorf("List(bea, 2) = %+v, %v; quer caio", rest, err)
	}
}

// migratedAppPool aplica as migrações com o papel dono, cria os tenants A e B
// e devolve um pool com o papel da aplicação: os testes também provam os
// GRANTs e as políticas das migrações.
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

// countAllUsers conta os usuários sem filtro de tenant: só a política de RLS
// limita o resultado.
func countAllUsers(t *testing.T, pool *postgres.Pool, tenantID string) int {
	t.Helper()

	var count int
	err := postgres.InTenant(t.Context(), pool, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(t.Context(), "SELECT count(*) FROM users").Scan(&count)
	})
	if err != nil {
		t.Fatalf("contando usuários do tenant %s: %v", tenantID, err)
	}
	return count
}

func newUser(t *testing.T, tenant, id, email string) domain.User {
	t.Helper()

	parsedID, err := domain.ParseUserID(id)
	if err != nil {
		t.Fatalf("ParseUserID(%q): %v", id, err)
	}
	parsedEmail, err := domain.NewEmail(email)
	if err != nil {
		t.Fatalf("NewEmail(%q): %v", email, err)
	}
	name, err := domain.NewName("Usuário " + email)
	if err != nil {
		t.Fatalf("NewName: %v", err)
	}
	hash, err := domain.ParsePasswordHash("$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA")
	if err != nil {
		t.Fatalf("ParsePasswordHash: %v", err)
	}
	return domain.NewUser(parsedID, mustTenantID(t, tenant), parsedEmail, name, hash, createdAt)
}

func mustTenantID(t *testing.T, raw string) domain.TenantID {
	t.Helper()

	id, err := domain.ParseTenantID(raw)
	if err != nil {
		t.Fatalf("ParseTenantID(%q): %v", raw, err)
	}
	return id
}
