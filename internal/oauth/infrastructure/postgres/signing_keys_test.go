package postgres_test

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
	oauthpg "github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/postgres"
)

func TestSigningKeysCreateAndReadTheChain(t *testing.T) {
	t.Parallel()

	keys := oauthpg.NewSigningKeys(migratedAppPool(t))
	first := newKey(t, tenantA, keyOne, createdAt)
	second := newKey(t, tenantA, keyTwo, createdAt.Add(24*time.Hour))
	if err := keys.Create(t.Context(), first, domain.KeyID{}); err != nil {
		t.Fatalf("Create(primeira): %v", err)
	}
	if err := keys.Create(t.Context(), second, first.ID); err != nil {
		t.Fatalf("Create(segunda): %v", err)
	}

	got, err := keys.Keys(t.Context(), mustTenantID(t, tenantA))
	if err != nil {
		t.Fatalf("Keys: %v", err)
	}
	if want := []domain.SigningKey{first, second}; !reflect.DeepEqual(got, want) {
		t.Errorf("Keys = %+v, quer %+v", got, want)
	}
}

func TestSigningKeysOfATenantWithoutKeysIsEmpty(t *testing.T) {
	t.Parallel()

	keys := oauthpg.NewSigningKeys(migratedAppPool(t))
	got, err := keys.Keys(t.Context(), mustTenantID(t, tenantA))
	if err != nil || len(got) != 0 {
		t.Errorf("Keys = %+v, %v, quer nenhuma chave", got, err)
	}
}

// Duas rotações que leram as mesmas chaves tentam suceder a mesma: só uma
// grava.
func TestSigningKeysRejectASecondSuccessor(t *testing.T) {
	t.Parallel()

	keys := oauthpg.NewSigningKeys(migratedAppPool(t))
	first := newKey(t, tenantA, keyOne, createdAt)
	if err := keys.Create(t.Context(), first, domain.KeyID{}); err != nil {
		t.Fatalf("Create(primeira): %v", err)
	}

	tests := []struct {
		name     string
		id       string
		replaces domain.KeyID
	}{
		{"outra primeira chave", keyThree, domain.KeyID{}},
		{"outra sucessora da primeira", keyThree, first.ID},
	}
	if err := keys.Create(t.Context(), newKey(t, tenantA, keyTwo, createdAt.Add(time.Hour)), first.ID); err != nil {
		t.Fatalf("Create(segunda): %v", err)
	}
	for _, tt := range tests {
		err := keys.Create(t.Context(), newKey(t, tenantA, tt.id, createdAt.Add(time.Hour)), tt.replaces)
		if !errors.Is(err, application.ErrKeyRotationConflict) {
			t.Errorf("%s: Create = %v, quer ErrKeyRotationConflict", tt.name, err)
		}
	}
}

func TestSigningKeysCreateRejectsUnknownTenant(t *testing.T) {
	t.Parallel()

	keys := oauthpg.NewSigningKeys(migratedAppPool(t))
	err := keys.Create(t.Context(), newKey(t, unknownTenant, keyOne, createdAt), domain.KeyID{})
	if !errors.Is(err, application.ErrTenantNotFound) {
		t.Errorf("Create = %v, quer ErrTenantNotFound", err)
	}
}

func TestSigningKeysAreIsolatedByTenant(t *testing.T) {
	t.Parallel()

	pool := migratedAppPool(t)
	keys := oauthpg.NewSigningKeys(pool)
	if err := keys.Create(t.Context(), newKey(t, tenantA, keyOne, createdAt), domain.KeyID{}); err != nil {
		t.Fatalf("Create(A): %v", err)
	}
	// Cada tenant tem a própria primeira chave.
	if err := keys.Create(t.Context(), newKey(t, tenantB, keyTwo, createdAt), domain.KeyID{}); err != nil {
		t.Fatalf("Create(B): %v", err)
	}

	if got, err := keys.Keys(t.Context(), mustTenantID(t, tenantB)); err != nil || len(got) != 1 || got[0].ID.String() != keyTwo {
		t.Errorf("Keys(B) = %+v, %v, quer só %s", got, err, keyTwo)
	}
	if n := countAll(t, pool, tenantB, "signing_keys"); n != 1 {
		t.Errorf("o tenant B enxerga %d chaves, quer 1", n)
	}
}
