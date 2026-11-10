package application_test

import (
	"context"
	"errors"
	"time"

	"github.com/diegodesousas841/authenticator/internal/access/application"
	"github.com/diegodesousas841/authenticator/internal/access/domain"
)

// fixedTime é o instante que o relógio falso devolve.
var fixedTime = time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)

const (
	tenantA       = "7c1d9e44-2f5b-4c8e-b1a7-3e9d5f2a6b02"
	unknownTenant = "9f8e7d6c-5b4a-4c3d-8e2f-1a0b9c8d7e6f"

	billingID  = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a01"
	paymentsID = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a02"
	missingID  = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8aff"

	billingAudience = "https://billing.acme.com"
)

var errBoom = errors.New("falha simulada")

type fakeClock struct{ now time.Time }

func (c fakeClock) Now() time.Time { return c.now }

// fakeAPIIDs devolve os IDs na ordem dada, ou err.
type fakeAPIIDs struct {
	ids []string
	err error
}

func (f *fakeAPIIDs) NewAPIID() (domain.APIID, error) {
	if f.err != nil {
		return domain.APIID{}, f.err
	}
	raw := f.ids[0]
	f.ids = f.ids[1:]
	return domain.ParseAPIID(raw)
}

// fakeAPIs guarda APIs em memória, com os erros que o banco devolveria.
type fakeAPIs struct {
	byID      map[string]domain.API
	writes    int
	updateErr error
}

func newFakeAPIs(apis ...domain.API) *fakeAPIs {
	f := &fakeAPIs{byID: map[string]domain.API{}}
	for _, api := range apis {
		f.byID[api.ID.String()] = api
	}
	return f
}

func (f *fakeAPIs) Create(_ context.Context, api domain.API) error {
	if api.TenantID.String() == unknownTenant {
		return application.ErrTenantNotFound
	}
	for _, existing := range f.byID {
		if existing.Audience == api.Audience {
			return application.ErrAudienceTaken
		}
	}
	f.byID[api.ID.String()] = api
	f.writes++
	return nil
}

func (f *fakeAPIs) FindByID(_ context.Context, _ domain.TenantID, id domain.APIID) (domain.API, error) {
	api, ok := f.byID[id.String()]
	if !ok {
		return domain.API{}, application.ErrAPINotFound
	}
	return api, nil
}
