package application_test

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/client/application"
	"github.com/diegodesousas841/authenticator/internal/client/domain"
)

// fixedTime é o instante que o relógio falso devolve.
var fixedTime = time.Date(2026, 11, 4, 12, 0, 0, 0, time.UTC)

const (
	tenantA       = "7c1d9e44-2f5b-4c8e-b1a7-3e9d5f2a6b02"
	tenantB       = "3a2b1c0d-9e8f-4a7b-8c6d-5e4f3a2b1c03"
	unknownTenant = "9f8e7d6c-5b4a-4c3d-8e2f-1a0b9c8d7e6f"

	portalID = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a01"
	batchID  = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a02"
	spaID    = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a03"

	callback = "https://portal.acme.com/callback"
)

var errBoom = errors.New("falha simulada")

type fakeClock struct{ now time.Time }

func (c fakeClock) Now() time.Time { return c.now }

// fakeIDs devolve os IDs na ordem dada, ou err.
type fakeIDs struct {
	ids []string
	err error
}

func (f *fakeIDs) NewID() (domain.ClientID, error) {
	if f.err != nil {
		return domain.ClientID{}, f.err
	}
	raw := f.ids[0]
	f.ids = f.ids[1:]
	return domain.ParseClientID(raw)
}

// fakeSecrets gera segredos numerados, para o teste saber qual foi entregue.
type fakeSecrets struct {
	issued int
	err    error
}

func (f *fakeSecrets) NewSecret() (domain.ClientSecret, error) {
	if f.err != nil {
		return domain.ClientSecret{}, f.err
	}
	f.issued++
	return domain.ParseClientSecret(issued(f.issued))
}

func issued(n int) string {
	return "segredo-gerado-" + strconv.Itoa(n)
}

// fakeHasher devolve um hash legível, que deixa o teste conferir qual segredo
// virou hash.
type fakeHasher struct {
	err error
}

func (f *fakeHasher) Hash(secret domain.ClientSecret) (domain.SecretHash, error) {
	if f.err != nil {
		return domain.SecretHash{}, f.err
	}
	return domain.ParseSecretHash(fakeHash(secret.Plaintext()))
}

func fakeHash(plaintext string) string {
	return "sha:" + plaintext
}

// fakeClients substitui o banco nos testes: conhece os tenants A e B e não
// deixa um tenant enxergar o client de outro.
type fakeClients struct {
	tenants   map[string]bool
	clients   []domain.Client
	writes    int
	lastLimit int
	// afterFind, se definido, roda uma vez depois de FindByID, simulando
	// outra requisição que grava entre a leitura e a gravação.
	afterFind func()
}

func newFakeClients(clients ...domain.Client) *fakeClients {
	return &fakeClients{tenants: map[string]bool{tenantA: true, tenantB: true}, clients: clients}
}

func (f *fakeClients) Create(_ context.Context, client domain.Client) error {
	f.writes++
	if !f.tenants[client.TenantID.String()] {
		return application.ErrTenantNotFound
	}
	f.clients = append(f.clients, client)
	return nil
}

func (f *fakeClients) FindByID(_ context.Context, tenantID domain.TenantID, id domain.ClientID) (domain.Client, error) {
	for _, client := range f.clients {
		if client.TenantID == tenantID && client.ID == id {
			if f.afterFind != nil {
				afterFind := f.afterFind
				f.afterFind = nil
				afterFind()
			}
			return client, nil
		}
	}
	return domain.Client{}, application.ErrClientNotFound
}

func (f *fakeClients) Update(_ context.Context, client domain.Client, expectedUpdatedAt time.Time) error {
	f.writes++
	for i, saved := range f.clients {
		if saved.TenantID == client.TenantID && saved.ID == client.ID {
			if !saved.UpdatedAt.Equal(expectedUpdatedAt) {
				return application.ErrClientConflict
			}
			f.clients[i] = client
			return nil
		}
	}
	return application.ErrClientNotFound
}

// saved devolve o client id como está gravado.
func (f *fakeClients) saved(t *testing.T, id string) domain.Client {
	t.Helper()

	for _, client := range f.clients {
		if client.ID.String() == id {
			return client
		}
	}
	t.Fatalf("client %s não está gravado", id)
	return domain.Client{}
}

func (f *fakeClients) List(_ context.Context, tenantID domain.TenantID, after domain.ClientID, limit int) ([]domain.Client, error) {
	f.lastLimit = limit
	var page []domain.Client
	for _, client := range f.clients {
		if client.TenantID == tenantID && client.ID.String() > after.String() {
			page = append(page, client)
		}
	}
	slices.SortFunc(page, func(a, b domain.Client) int { return cmp.Compare(a.ID.String(), b.ID.String()) })
	return page[:min(limit, len(page))], nil
}

// newClient monta um client confidential do tenant, com o hash de
// issued(1), por meio do domínio.
func newClient(t *testing.T, tenant, id, name string) domain.Client {
	t.Helper()

	parsedTenant, err := domain.ParseTenantID(tenant)
	if err != nil {
		t.Fatalf("ParseTenantID: %v", err)
	}
	parsedID, err := domain.ParseClientID(id)
	if err != nil {
		t.Fatalf("ParseClientID: %v", err)
	}
	parsedName, err := domain.NewName(name)
	if err != nil {
		t.Fatalf("NewName: %v", err)
	}
	grants, err := domain.ParseGrantTypes([]string{"authorization_code", "client_credentials"})
	if err != nil {
		t.Fatalf("ParseGrantTypes: %v", err)
	}
	uris, err := domain.NewRedirectURIs([]string{callback})
	if err != nil {
		t.Fatalf("NewRedirectURIs: %v", err)
	}
	settings, err := domain.NewSettings(domain.ClientTypeConfidential, grants, uris)
	if err != nil {
		t.Fatalf("NewSettings: %v", err)
	}
	hash, err := domain.ParseSecretHash(fakeHash(issued(1)))
	if err != nil {
		t.Fatalf("ParseSecretHash: %v", err)
	}
	client, err := domain.NewClient(parsedID, parsedTenant, parsedName, settings, hash, fixedTime)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return client
}

// newPublicClient monta um client public do tenant, sem segredo.
func newPublicClient(t *testing.T, tenant, id string) domain.Client {
	t.Helper()

	parsedTenant, err := domain.ParseTenantID(tenant)
	if err != nil {
		t.Fatalf("ParseTenantID: %v", err)
	}
	parsedID, err := domain.ParseClientID(id)
	if err != nil {
		t.Fatalf("ParseClientID: %v", err)
	}
	name, err := domain.NewName("SPA")
	if err != nil {
		t.Fatalf("NewName: %v", err)
	}
	grants, err := domain.ParseGrantTypes([]string{"authorization_code"})
	if err != nil {
		t.Fatalf("ParseGrantTypes: %v", err)
	}
	uris, err := domain.NewRedirectURIs([]string{callback})
	if err != nil {
		t.Fatalf("NewRedirectURIs: %v", err)
	}
	settings, err := domain.NewSettings(domain.ClientTypePublic, grants, uris)
	if err != nil {
		t.Fatalf("NewSettings: %v", err)
	}
	client, err := domain.NewClient(parsedID, parsedTenant, name, settings, domain.SecretHash{}, fixedTime)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return client
}

// Verify confere o segredo comparando com o hash legível de fakeHash.
func (f *fakeHasher) Verify(hash domain.SecretHash, secret domain.ClientSecret) bool {
	return hash.Encoded() == fakeHash(secret.Plaintext())
}
