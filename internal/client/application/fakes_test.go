package application_test

import (
	"context"
	"errors"
	"strconv"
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
	tenants map[string]bool
	clients []domain.Client
	writes  int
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
