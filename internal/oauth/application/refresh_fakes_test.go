package application_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

const familyOne = "8a7b6c5d-4e3f-4a1b-9c8d-7e6f5a4b3c2d"

type fakeFamilyIDs struct{ err error }

func (f fakeFamilyIDs) NewFamilyID() (domain.FamilyID, error) {
	if f.err != nil {
		return domain.FamilyID{}, f.err
	}
	return domain.ParseFamilyID(familyOne)
}

// fakeRefresh guarda famílias e refresh tokens em memória, com a troca
// que o banco faz só uma vez por refresh.
type fakeRefresh struct {
	families map[domain.FamilyID]domain.RefreshFamily
	tokens   map[domain.TokenHash]domain.RefreshToken
	err      error
	// rotateErr simula outra troca concorrente que gastou o refresh antes.
	rotateErr error
}

func newFakeRefresh() *fakeRefresh {
	return &fakeRefresh{families: map[domain.FamilyID]domain.RefreshFamily{}, tokens: map[domain.TokenHash]domain.RefreshToken{}}
}

func (f *fakeRefresh) Open(_ context.Context, family domain.RefreshFamily, first domain.RefreshToken) error {
	if f.err != nil {
		return f.err
	}
	f.families[family.ID] = family
	f.tokens[first.Hash] = first
	return nil
}

func (f *fakeRefresh) Find(_ context.Context, tenantID domain.TenantID, hash domain.TokenHash) (domain.RefreshFamily, domain.RefreshToken, error) {
	token, ok := f.tokens[hash]
	if !ok {
		return domain.RefreshFamily{}, domain.RefreshToken{}, fmt.Errorf("%w: refresh desconhecido", domain.ErrInvalidGrant)
	}
	family, ok := f.families[token.FamilyID]
	if !ok || family.TenantID != tenantID {
		return domain.RefreshFamily{}, domain.RefreshToken{}, fmt.Errorf("%w: refresh desconhecido", domain.ErrInvalidGrant)
	}
	return family, token, nil
}

func (f *fakeRefresh) Rotate(_ context.Context, _ domain.TenantID, used domain.TokenHash, next domain.RefreshToken) error {
	if f.rotateErr != nil {
		return f.rotateErr
	}
	token := f.tokens[used]
	if token.Used {
		return fmt.Errorf("%w: %w", domain.ErrInvalidGrant, domain.ErrRefreshTokenReused)
	}
	token.Used = true
	f.tokens[used] = token
	f.tokens[next.Hash] = next
	return nil
}

func (f *fakeRefresh) Revoke(_ context.Context, _ domain.TenantID, id domain.FamilyID) error {
	if f.err != nil {
		return f.err
	}
	delete(f.families, id)
	for hash, token := range f.tokens {
		if token.FamilyID == id {
			delete(f.tokens, hash)
		}
	}
	return nil
}

func mustTenantID(t *testing.T, raw string) domain.TenantID {
	t.Helper()
	id, err := domain.ParseTenantID(raw)
	if err != nil {
		t.Fatal(err)
	}
	return id
}
