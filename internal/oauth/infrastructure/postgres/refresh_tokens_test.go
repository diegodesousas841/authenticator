package postgres_test

import (
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
	oauthpg "github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/postgres"
)

const (
	familyOne = "8a7b6c5d-4e3f-4a1b-9c8d-7e6f5a4b3c2d"
	familyTwo = "8a7b6c5d-4e3f-4a1b-9c8d-7e6f5a4b3c2e"
)

// newFamily é uma família da SPA para ana no tenant, aberta em at, com o
// primeiro refresh de '1'.
func newFamily(t *testing.T, tenant, id string, at time.Time) (domain.RefreshFamily, domain.RefreshToken) {
	t.Helper()
	familyID, err := domain.ParseFamilyID(id)
	if err != nil {
		t.Fatal(err)
	}
	params := mustParams(t)
	family := domain.RefreshFamily{
		ID: familyID, TenantID: mustTenantID(t, tenant), ClientID: spaID, UserID: anaID, Resource: params.Resource,
		Scope: params.Scope, AuthTime: at.Add(-time.Minute), CreatedAt: at, ExpiresAt: at.Add(domain.RefreshFamilyLifetime),
	}
	return family, family.Issue(hashOf(t, '1'), at)
}

func TestRefreshTokensOpenAndFindEveryField(t *testing.T) {
	t.Parallel()

	refresh := oauthpg.NewRefreshTokens(migratedAppPool(t))
	family, first := newFamily(t, tenantA, familyOne, createdAt)
	if err := refresh.Open(t.Context(), family, first); err != nil {
		t.Fatalf("Open: %v", err)
	}
	gotFamily, gotToken, err := refresh.Find(t.Context(), family.TenantID, first.Hash)
	if err != nil || !reflect.DeepEqual(gotFamily, family) || !reflect.DeepEqual(gotToken, first) {
		t.Fatalf("Find = %+v, %+v, %v\nquer %+v, %+v", gotFamily, gotToken, err, family, first)
	}
	if _, _, err := refresh.Find(t.Context(), mustTenantID(t, tenantB), first.Hash); !errors.Is(err, domain.ErrInvalidGrant) {
		t.Errorf("outro tenant achou o refresh: %v", err)
	}
}

func TestRefreshTokensRotateOnlyOnce(t *testing.T) {
	t.Parallel()

	refresh := oauthpg.NewRefreshTokens(migratedAppPool(t))
	family, first := newFamily(t, tenantA, familyOne, createdAt)
	if err := refresh.Open(t.Context(), family, first); err != nil {
		t.Fatal(err)
	}
	next := family.Issue(hashOf(t, '2'), createdAt.Add(time.Hour))
	if err := refresh.Rotate(t.Context(), family.TenantID, first.Hash, next); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if _, used, err := refresh.Find(t.Context(), family.TenantID, first.Hash); err != nil || !used.Used {
		t.Errorf("o refresh girado = %+v, %v; quer usado", used, err)
	}
	if _, got, err := refresh.Find(t.Context(), family.TenantID, next.Hash); err != nil || !reflect.DeepEqual(got, next) {
		t.Errorf("o próximo = %+v, %v; quer %+v", got, err, next)
	}

	again := family.Issue(hashOf(t, '3'), createdAt.Add(time.Hour))
	if err := refresh.Rotate(t.Context(), family.TenantID, first.Hash, again); !errors.Is(err, domain.ErrRefreshTokenReused) ||
		!errors.Is(err, domain.ErrInvalidGrant) {
		t.Errorf("Rotate de refresh usado = %v, quer ErrRefreshTokenReused e ErrInvalidGrant", err)
	}
	if _, _, err := refresh.Find(t.Context(), family.TenantID, again.Hash); !errors.Is(err, domain.ErrInvalidGrant) {
		t.Errorf("o reuso gravou um refresh: %v", err)
	}
}

func TestRefreshTokensConcurrentRotationsHaveOneWinner(t *testing.T) {
	t.Parallel()

	refresh := oauthpg.NewRefreshTokens(migratedAppPool(t))
	family, first := newFamily(t, tenantA, familyOne, createdAt)
	if err := refresh.Open(t.Context(), family, first); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make([]error, 2)
	for i, digit := range []byte{'2', '3'} {
		wg.Go(func() {
			results[i] = refresh.Rotate(t.Context(), family.TenantID, first.Hash, family.Issue(hashOf(t, digit), createdAt))
		})
	}
	wg.Wait()
	reused := 0
	for _, err := range results {
		switch {
		case errors.Is(err, domain.ErrRefreshTokenReused):
			reused++
		case err != nil:
			t.Errorf("Rotate = %v", err)
		}
	}
	if reused != 1 {
		t.Errorf("%d trocas viram reuso, quer 1: %v", reused, results)
	}
}

func TestRefreshTokensRevokeRemovesTheFamilyAndItsTokens(t *testing.T) {
	t.Parallel()

	pool := migratedAppPool(t)
	refresh := oauthpg.NewRefreshTokens(pool)
	family, first := newFamily(t, tenantA, familyOne, createdAt)
	if err := refresh.Open(t.Context(), family, first); err != nil {
		t.Fatal(err)
	}
	if err := refresh.Rotate(t.Context(), family.TenantID, first.Hash, family.Issue(hashOf(t, '2'), createdAt)); err != nil {
		t.Fatal(err)
	}
	if err := refresh.Revoke(t.Context(), family.TenantID, family.ID); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if families, tokens := countAll(t, pool, tenantA, "refresh_families"), countAll(t, pool, tenantA, "refresh_tokens"); families+tokens != 0 {
		t.Errorf("sobraram %d famílias e %d refresh", families, tokens)
	}
	if err := refresh.Revoke(t.Context(), family.TenantID, family.ID); err != nil {
		t.Errorf("Revoke de família que não existe = %v, quer nil", err)
	}
}

func TestRefreshTokensPurgeExpiredFamiliesOnOpen(t *testing.T) {
	t.Parallel()

	pool := migratedAppPool(t)
	refresh := oauthpg.NewRefreshTokens(pool)
	old, oldFirst := newFamily(t, tenantA, familyOne, createdAt)
	if err := refresh.Open(t.Context(), old, oldFirst); err != nil {
		t.Fatal(err)
	}
	later, _ := newFamily(t, tenantA, familyTwo, old.ExpiresAt)
	if err := refresh.Open(t.Context(), later, later.Issue(hashOf(t, '4'), later.CreatedAt)); err != nil {
		t.Fatal(err)
	}
	if families, tokens := countAll(t, pool, tenantA, "refresh_families"), countAll(t, pool, tenantA, "refresh_tokens"); families != 1 || tokens != 1 {
		t.Errorf("%d famílias e %d refresh depois de uma vencer, quer 1 e 1", families, tokens)
	}
}
