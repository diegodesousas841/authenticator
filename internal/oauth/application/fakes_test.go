package application_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// fixedTime é o instante que o relógio falso devolve.
var fixedTime = time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)

const (
	tenantA       = "7c1d9e44-2f5b-4c8e-b1a7-3e9d5f2a6b02"
	unknownTenant = "9f8e7d6c-5b4a-4c3d-8e2f-1a0b9c8d7e6f"

	keyOne = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a01"
	keyTwo = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a02"

	activationDelay = 24 * time.Hour
	retentionPeriod = time.Hour
)

var errBoom = errors.New("falha simulada")

func mustPolicy(t *testing.T) domain.RotationPolicy {
	t.Helper()
	policy, err := domain.NewRotationPolicy(activationDelay, retentionPeriod)
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

type fakeClock struct{ now time.Time }

func (c *fakeClock) Now() time.Time { return c.now }

// fakeKeyIDs devolve os IDs na ordem dada, ou err.
type fakeKeyIDs struct {
	ids []string
	err error
}

func (f *fakeKeyIDs) NewKeyID() (domain.KeyID, error) {
	if f.err != nil {
		return domain.KeyID{}, f.err
	}
	raw := f.ids[0]
	f.ids = f.ids[1:]
	return domain.ParseKeyID(raw)
}

// fakeGenerator devolve um JWK que só carrega o kid, e uma chave privada que
// é o próprio kid, para que o teste confira o que foi cifrado.
type fakeGenerator struct {
	err error
	alg domain.Algorithm
}

func (f *fakeGenerator) Generate(id domain.KeyID, alg domain.Algorithm) (domain.PublicKey, application.PrivateKey, error) {
	if f.err != nil {
		return domain.PublicKey{}, application.PrivateKey{}, f.err
	}
	f.alg = alg
	public, err := domain.ParsePublicKey([]byte(`{"kid":"` + id.String() + `"}`))
	return public, application.NewPrivateKey([]byte("privada-" + id.String())), err
}

// fakeSealer "cifra" juntando o tenant, o kid e a chave em claro.
type fakeSealer struct{ err error }

func (f fakeSealer) Seal(tenantID domain.TenantID, id domain.KeyID, private application.PrivateKey) (domain.SealedPrivateKey, error) {
	if f.err != nil {
		return domain.SealedPrivateKey{}, f.err
	}
	return domain.ParseSealedPrivateKey([]byte(tenantID.String() + "|" + id.String() + "|" + string(private.Encoded())))
}

// fakeKeys guarda chaves em memória, com os erros que o banco devolveria: a
// chave só pode ser substituída uma vez, como garante a restrição do banco.
type fakeKeys struct {
	keys      []domain.SigningKey
	replaced  map[string]bool
	created   []domain.SigningKey
	replaces  []domain.KeyID
	readErr   error
	createErr error
}

func newFakeKeys(keys ...domain.SigningKey) *fakeKeys {
	return &fakeKeys{keys: keys, replaced: map[string]bool{}}
}

func (f *fakeKeys) Keys(_ context.Context, tenantID domain.TenantID) ([]domain.SigningKey, error) {
	if f.readErr != nil {
		return nil, f.readErr
	}
	var out []domain.SigningKey
	for _, k := range f.keys {
		if k.TenantID == tenantID {
			out = append(out, k)
		}
	}
	return out, nil
}

func (f *fakeKeys) Create(_ context.Context, key domain.SigningKey, replaces domain.KeyID) error {
	if f.createErr != nil {
		return f.createErr
	}
	if key.TenantID.String() == unknownTenant {
		return application.ErrTenantNotFound
	}
	if f.replaced[replaces.String()] {
		return application.ErrKeyRotationConflict
	}
	f.replaced[replaces.String()] = true
	f.keys = append(f.keys, key)
	f.created = append(f.created, key)
	f.replaces = append(f.replaces, replaces)
	return nil
}

// storedKey é uma chave já gravada do tenantA.
func storedKey(t *testing.T, id string, activatesAt time.Time) domain.SigningKey {
	t.Helper()
	keyID, err := domain.ParseKeyID(id)
	if err != nil {
		t.Fatal(err)
	}
	tenantID, err := domain.ParseTenantID(tenantA)
	if err != nil {
		t.Fatal(err)
	}
	public, err := domain.ParsePublicKey([]byte(`{"kid":"` + id + `"}`))
	if err != nil {
		t.Fatal(err)
	}
	private, err := domain.ParseSealedPrivateKey([]byte("cifrada"))
	if err != nil {
		t.Fatal(err)
	}
	return domain.SigningKey{
		ID: keyID, TenantID: tenantID, Algorithm: domain.AlgorithmRS256,
		PublicKey: public, PrivateKey: private, CreatedAt: activatesAt, ActivatesAt: activatesAt,
	}
}
