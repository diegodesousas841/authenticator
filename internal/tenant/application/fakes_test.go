package application_test

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/tenant/application"
	"github.com/diegodesousas841/authenticator/internal/tenant/domain"
)

// fixedTime é o instante que o relógio falso devolve.
var fixedTime = time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)

const (
	acmeID  = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a01"
	otherID = "7c1d9e44-2f5b-4c8e-b1a7-3e9d5f2a6b02"
)

type fakeClock struct{ now time.Time }

func (c fakeClock) Now() time.Time { return c.now }

// fakeIDs devolve os IDs na ordem dada, ou err.
type fakeIDs struct {
	ids []string
	err error
}

func (f *fakeIDs) NewID() (domain.ID, error) {
	if f.err != nil {
		return domain.ID{}, f.err
	}
	raw := f.ids[0]
	f.ids = f.ids[1:]
	return domain.ParseID(raw)
}

// fakeTenants substitui o banco nos testes e cumpre o contrato das portas de
// tenant, inclusive ErrSlugTaken e ErrTenantNotFound.
type fakeTenants struct {
	byID      map[string]domain.Tenant
	writes    int
	lastAfter string
	lastLimit int
	// afterFind, se definido, roda uma vez depois de FindByID, simulando
	// outra requisição que grava entre a leitura e a gravação.
	afterFind func()
}

func newFakeTenants(tenants ...domain.Tenant) *fakeTenants {
	f := &fakeTenants{byID: map[string]domain.Tenant{}}
	for _, tenant := range tenants {
		f.byID[tenant.ID.String()] = tenant
	}
	return f
}

func (f *fakeTenants) Create(_ context.Context, tenant domain.Tenant) error {
	f.writes++
	for _, existing := range f.byID {
		if existing.Slug == tenant.Slug {
			return application.ErrSlugTaken
		}
	}
	f.byID[tenant.ID.String()] = tenant
	return nil
}

func (f *fakeTenants) Update(_ context.Context, tenant domain.Tenant, expectedUpdatedAt time.Time) error {
	f.writes++
	saved, ok := f.byID[tenant.ID.String()]
	if !ok {
		return application.ErrTenantNotFound
	}
	if !saved.UpdatedAt.Equal(expectedUpdatedAt) {
		return application.ErrTenantConflict
	}
	f.byID[tenant.ID.String()] = tenant
	return nil
}

func (f *fakeTenants) FindByID(_ context.Context, id domain.ID) (domain.Tenant, error) {
	tenant, ok := f.byID[id.String()]
	if !ok {
		return domain.Tenant{}, application.ErrTenantNotFound
	}
	if f.afterFind != nil {
		afterFind := f.afterFind
		f.afterFind = nil
		afterFind()
	}
	return tenant, nil
}

func (f *fakeTenants) FindBySlug(_ context.Context, slug domain.Slug) (domain.Tenant, error) {
	for _, tenant := range f.byID {
		if tenant.Slug == slug {
			return tenant, nil
		}
	}
	return domain.Tenant{}, application.ErrTenantNotFound
}

func (f *fakeTenants) List(_ context.Context, after string, limit int) ([]domain.Tenant, error) {
	f.lastAfter, f.lastLimit = after, limit
	var all []domain.Tenant
	for _, tenant := range f.byID {
		if tenant.Slug.String() > after {
			all = append(all, tenant)
		}
	}
	slices.SortFunc(all, func(a, b domain.Tenant) int { return cmp.Compare(a.Slug.String(), b.Slug.String()) })
	return all[:min(limit, len(all))], nil
}

// tenant monta um tenant ativo criado em fixedTime.
func tenant(t *testing.T, id, slug, name string) domain.Tenant {
	t.Helper()

	parsedID, err := domain.ParseID(id)
	if err != nil {
		t.Fatalf("ParseID(%q): %v", id, err)
	}
	parsedSlug, err := domain.NewSlug(slug)
	if err != nil {
		t.Fatalf("NewSlug(%q): %v", slug, err)
	}
	parsedName, err := domain.NewName(name)
	if err != nil {
		t.Fatalf("NewName(%q): %v", name, err)
	}
	return domain.NewTenant(parsedID, parsedSlug, parsedName, fixedTime)
}

// disabled devolve tenant desativado em fixedTime.
func disabled(tenant domain.Tenant) domain.Tenant {
	tenant.Status = domain.StatusDisabled
	return tenant
}

var errBoom = errors.New("falha simulada")
