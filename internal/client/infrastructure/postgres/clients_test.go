package postgres_test

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/diegodesousas841/authenticator/internal/client/application"
	"github.com/diegodesousas841/authenticator/internal/client/domain"
	clientpg "github.com/diegodesousas841/authenticator/internal/client/infrastructure/postgres"
	"github.com/diegodesousas841/authenticator/internal/platform/postgres"
	"github.com/diegodesousas841/authenticator/internal/platform/postgres/migrate"
	"github.com/diegodesousas841/authenticator/internal/platform/postgres/postgrestest"
	"github.com/diegodesousas841/authenticator/migrations"
)

const (
	tenantA       = "7c1d9e44-2f5b-4c8e-b1a7-3e9d5f2a6b02"
	tenantB       = "3a2b1c0d-9e8f-4a7b-8c6d-5e4f3a2b1c03"
	unknownTenant = "9f8e7d6c-5b4a-4c3d-8e2f-1a0b9c8d7e6f"

	portalID = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8c01"
	spaID    = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8c02"
	batchID  = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8c03"
)

// createdAt tem precisão de microssegundos, como o timestamptz do Postgres.
var createdAt = time.Date(2026, 11, 2, 12, 0, 0, 123456000, time.UTC)

func TestClientsCreateAndFind(t *testing.T) {
	t.Parallel()

	clients := clientpg.NewClients(migratedAppPool(t))
	for _, client := range []domain.Client{
		newClient(t, tenantA, portalID),
		newPublicClient(t, tenantA, spaID),
	} {
		if err := clients.Create(t.Context(), client); err != nil {
			t.Fatalf("Create(%s): %v", client.Name, err)
		}
		if got, err := clients.FindByID(t.Context(), client.TenantID, client.ID); err != nil || !reflect.DeepEqual(got, client) {
			t.Errorf("FindByID = %+v, %v; quer %+v", got, err, client)
		}
	}
}

// Durante o período de graça de uma rotação, o client tem dois segredos, e o
// anterior volta com o prazo.
func TestClientsKeepPreviousSecret(t *testing.T) {
	t.Parallel()

	clients := clientpg.NewClients(migratedAppPool(t))
	client := newClient(t, tenantA, portalID)
	if err := client.RotateSecret(mustHash(t, "sha256$novo"), createdAt.Add(time.Hour), 24*time.Hour); err != nil {
		t.Fatalf("RotateSecret: %v", err)
	}
	if err := clients.Create(t.Context(), client); err != nil {
		t.Fatalf("Create: %v", err)
	}
	got, err := clients.FindByID(t.Context(), client.TenantID, client.ID)
	if err != nil || !reflect.DeepEqual(got.Secrets, client.Secrets) {
		t.Errorf("FindByID devolveu os segredos %+v, %v; quer %+v", got.Secrets, err, client.Secrets)
	}
}

func TestClientsCreateRejectsUnknownTenant(t *testing.T) {
	t.Parallel()

	clients := clientpg.NewClients(migratedAppPool(t))
	if err := clients.Create(t.Context(), newClient(t, unknownTenant, portalID)); !errors.Is(err, application.ErrTenantNotFound) {
		t.Errorf("Create = %v, quer ErrTenantNotFound", err)
	}
}

func TestClientsReportUnknownClient(t *testing.T) {
	t.Parallel()

	clients := clientpg.NewClients(migratedAppPool(t))
	unknown := newClient(t, tenantA, portalID)
	if _, err := clients.FindByID(t.Context(), unknown.TenantID, unknown.ID); !errors.Is(err, application.ErrClientNotFound) {
		t.Errorf("FindByID = %v, quer ErrClientNotFound", err)
	}
}

// O repositório não enxerga clients de outro tenant, e a política de RLS da
// tabela garante isso mesmo numa consulta sem filtro de tenant.
func TestClientsAreIsolatedByTenant(t *testing.T) {
	t.Parallel()

	pool := migratedAppPool(t)
	clients := clientpg.NewClients(pool)
	portal := newClient(t, tenantA, portalID)
	if err := clients.Create(t.Context(), portal); err != nil {
		t.Fatalf("Create: %v", err)
	}

	if _, err := clients.FindByID(t.Context(), mustTenantID(t, tenantB), portal.ID); !errors.Is(err, application.ErrClientNotFound) {
		t.Errorf("FindByID pelo tenant B = %v, quer ErrClientNotFound", err)
	}
	for tenant, want := range map[string]int{tenantA: 1, tenantB: 0} {
		if got := countAllClients(t, pool, tenant); got != want {
			t.Errorf("SELECT sem filtro no tenant %s enxerga %d clients, quer %d", tenant, got, want)
		}
	}
}

// A edição troca nome e URIs, e a rotação troca os segredos: Update grava
// tudo isso numa linha só.
func TestClientsUpdateSavesChanges(t *testing.T) {
	t.Parallel()

	clients := clientpg.NewClients(migratedAppPool(t))
	if err := clients.Create(t.Context(), newClient(t, tenantA, portalID)); err != nil {
		t.Fatalf("Create: %v", err)
	}
	read := mustFind(t, clients, tenantA, portalID)

	changed := read
	uris, err := domain.NewRedirectURIs([]string{"https://novo.acme.com/callback"})
	if err != nil {
		t.Fatalf("NewRedirectURIs: %v", err)
	}
	if err := changed.Update(mustName(t, "Portal novo"), uris, createdAt.Add(time.Minute)); err != nil {
		t.Fatalf("Client.Update: %v", err)
	}
	if err := changed.RotateSecret(mustHash(t, "sha256$novo"), createdAt.Add(time.Minute), time.Hour); err != nil {
		t.Fatalf("RotateSecret: %v", err)
	}
	if err := clients.Update(t.Context(), changed, read.UpdatedAt); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if got := mustFind(t, clients, tenantA, portalID); !reflect.DeepEqual(got, changed) {
		t.Errorf("FindByID depois do Update = %+v, quer %+v", got, changed)
	}
}

// Duas mudanças a partir da mesma leitura: a segunda recebe ErrClientConflict
// e não apaga a primeira.
func TestClientsUpdateRejectsStaleClient(t *testing.T) {
	t.Parallel()

	clients := clientpg.NewClients(migratedAppPool(t))
	if err := clients.Create(t.Context(), newClient(t, tenantA, portalID)); err != nil {
		t.Fatalf("Create: %v", err)
	}
	read := mustFind(t, clients, tenantA, portalID)

	first := rename(t, read, "Primeira", createdAt.Add(time.Minute))
	if err := clients.Update(t.Context(), first, read.UpdatedAt); err != nil {
		t.Fatalf("primeiro Update: %v", err)
	}
	second := rename(t, read, "Segunda", createdAt.Add(2*time.Minute))
	if err := clients.Update(t.Context(), second, read.UpdatedAt); !errors.Is(err, application.ErrClientConflict) {
		t.Errorf("Update com leitura antiga = %v, quer ErrClientConflict", err)
	}
	if got := mustFind(t, clients, tenantA, portalID); got.Name.String() != "Primeira" {
		t.Errorf("nome gravado = %s, quer Primeira", got.Name)
	}
}

// Um client de outro tenant é, para o repositório, um client que não existe.
func TestClientsUpdateReportsUnknownClient(t *testing.T) {
	t.Parallel()

	clients := clientpg.NewClients(migratedAppPool(t))
	portal := newClient(t, tenantA, portalID)
	if err := clients.Update(t.Context(), portal, portal.UpdatedAt); !errors.Is(err, application.ErrClientNotFound) {
		t.Errorf("Update de client inexistente = %v, quer ErrClientNotFound", err)
	}

	if err := clients.Create(t.Context(), portal); err != nil {
		t.Fatalf("Create: %v", err)
	}
	stolen := portal
	stolen.TenantID = mustTenantID(t, tenantB)
	if err := clients.Update(t.Context(), stolen, portal.UpdatedAt); !errors.Is(err, application.ErrClientNotFound) {
		t.Errorf("Update pelo tenant B = %v, quer ErrClientNotFound", err)
	}
}

func TestClientsListPagesByID(t *testing.T) {
	t.Parallel()

	clients := clientpg.NewClients(migratedAppPool(t))
	for _, client := range []domain.Client{
		newClient(t, tenantA, batchID),
		newClient(t, tenantA, portalID),
		newPublicClient(t, tenantA, spaID),
	} {
		if err := clients.Create(t.Context(), client); err != nil {
			t.Fatalf("Create(%s): %v", client.ID, err)
		}
	}
	tenant := mustTenantID(t, tenantA)

	first, err := clients.List(t.Context(), tenant, domain.ClientID{}, 2)
	if err != nil || len(first) != 2 || first[0].ID.String() != portalID || first[1].ID.String() != spaID {
		t.Fatalf("List(início, 2) = %+v, %v; quer portal e spa", first, err)
	}
	rest, err := clients.List(t.Context(), tenant, first[1].ID, 2)
	if err != nil || len(rest) != 1 || rest[0].ID.String() != batchID {
		t.Errorf("List(spa, 2) = %+v, %v; quer batch", rest, err)
	}
	if page, err := clients.List(t.Context(), mustTenantID(t, tenantB), domain.ClientID{}, 10); err != nil || len(page) != 0 {
		t.Errorf("List pelo tenant B = %+v, %v; quer vazia", page, err)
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

// countAllClients conta os clients sem filtro de tenant: só a política de RLS
// limita o resultado.
func countAllClients(t *testing.T, pool *postgres.Pool, tenantID string) int {
	t.Helper()

	var count int
	err := postgres.InTenant(t.Context(), pool, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(t.Context(), "SELECT count(*) FROM clients").Scan(&count)
	})
	if err != nil {
		t.Fatalf("contando clients do tenant %s: %v", tenantID, err)
	}
	return count
}

// newClient monta um client do tipo confidential com todos os grants.
func newClient(t *testing.T, tenant, id string) domain.Client {
	t.Helper()

	return buildClient(t, tenant, id, domain.ClientTypeConfidential,
		[]string{"authorization_code", "client_credentials", "refresh_token"},
		[]string{"https://portal.acme.com/callback", "http://127.0.0.1/callback"},
		mustHash(t, "sha256$atual"))
}

// newPublicClient monta um client do tipo public, sem segredo.
func newPublicClient(t *testing.T, tenant, id string) domain.Client {
	t.Helper()

	return buildClient(t, tenant, id, domain.ClientTypePublic,
		[]string{"authorization_code"}, []string{"com.acme.app:/callback"}, domain.SecretHash{})
}

func buildClient(
	t *testing.T, tenant, id string, clientType domain.ClientType, grants, uris []string, hash domain.SecretHash,
) domain.Client {
	t.Helper()

	clientID, err := domain.ParseClientID(id)
	if err != nil {
		t.Fatalf("ParseClientID(%q): %v", id, err)
	}
	name, err := domain.NewName("Client " + id[len(id)-2:])
	if err != nil {
		t.Fatalf("NewName: %v", err)
	}
	parsedGrants, err := domain.ParseGrantTypes(grants)
	if err != nil {
		t.Fatalf("ParseGrantTypes: %v", err)
	}
	parsedURIs, err := domain.NewRedirectURIs(uris)
	if err != nil {
		t.Fatalf("NewRedirectURIs: %v", err)
	}
	settings, err := domain.NewSettings(clientType, parsedGrants, parsedURIs)
	if err != nil {
		t.Fatalf("NewSettings: %v", err)
	}
	client, err := domain.NewClient(clientID, mustTenantID(t, tenant), name, settings, hash, createdAt)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return client
}

func mustHash(t *testing.T, encoded string) domain.SecretHash {
	t.Helper()

	hash, err := domain.ParseSecretHash(encoded)
	if err != nil {
		t.Fatalf("ParseSecretHash: %v", err)
	}
	return hash
}

func mustTenantID(t *testing.T, raw string) domain.TenantID {
	t.Helper()

	id, err := domain.ParseTenantID(raw)
	if err != nil {
		t.Fatalf("ParseTenantID(%q): %v", raw, err)
	}
	return id
}

func mustFind(t *testing.T, clients *clientpg.Clients, tenant, id string) domain.Client {
	t.Helper()

	clientID, err := domain.ParseClientID(id)
	if err != nil {
		t.Fatalf("ParseClientID(%q): %v", id, err)
	}
	client, err := clients.FindByID(t.Context(), mustTenantID(t, tenant), clientID)
	if err != nil {
		t.Fatalf("FindByID: %v", err)
	}
	return client
}

// rename devolve uma cópia de client com outro nome, como faria uma edição.
func rename(t *testing.T, client domain.Client, name string, now time.Time) domain.Client {
	t.Helper()

	if err := client.Update(mustName(t, name), client.Settings.RedirectURIs, now); err != nil {
		t.Fatalf("Client.Update: %v", err)
	}
	return client
}

func mustName(t *testing.T, raw string) domain.Name {
	t.Helper()

	name, err := domain.NewName(raw)
	if err != nil {
		t.Fatalf("NewName(%q): %v", raw, err)
	}
	return name
}
