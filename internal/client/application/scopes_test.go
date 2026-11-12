package application_test

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/client/application"
	"github.com/diegodesousas841/authenticator/internal/client/domain"
)

const billingAPI = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8aa1"

// fakeScopes confere os scopes contra o erro configurado.
type fakeScopes struct {
	err error
}

func (f fakeScopes) Check(context.Context, domain.TenantID, domain.Scopes) error {
	return f.err
}

func readInvoices() []application.ScopeInput {
	return []application.ScopeInput{{APIID: billingAPI, Permission: "invoices:read"}}
}

func TestCreateClientKeepsScopes(t *testing.T) {
	t.Parallel()

	clients := newFakeClients()
	uc := application.NewCreateClient(clients, &fakeIDs{ids: []string{portalID}}, &fakeSecrets{}, &fakeHasher{}, fakeScopes{}, fakeClock{fixedTime})
	in := portalInput()
	in.AllowedScopes, in.DefaultScopes = readInvoices(), readInvoices()

	out, err := uc.Execute(t.Context(), in)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	want := []application.ScopeOutput{{APIID: billingAPI, Permission: "invoices:read"}}
	if !reflect.DeepEqual(out.Client.AllowedScopes, want) || !reflect.DeepEqual(out.Client.DefaultScopes, want) {
		t.Errorf("Execute = %+v, quer os scopes %+v", out.Client, want)
	}
}

func TestCreateClientRejectsInvalidScopes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		change func(*application.CreateClientInput)
		scopes fakeScopes
		want   error
	}{
		{"malformado", func(in *application.CreateClientInput) {
			in.AllowedScopes = []application.ScopeInput{{APIID: "billing", Permission: "invoices:read"}}
		}, fakeScopes{}, domain.ErrInvalidScope},
		{"padrão fora dos permitidos", func(in *application.CreateClientInput) {
			in.DefaultScopes = readInvoices()
		}, fakeScopes{}, domain.ErrDefaultScopeNotAllowed},
		{"desconhecido", func(in *application.CreateClientInput) {
			in.AllowedScopes = readInvoices()
		}, fakeScopes{err: application.ErrUnknownScope}, application.ErrUnknownScope},
		{"falha ao conferir", func(in *application.CreateClientInput) {
			in.AllowedScopes = readInvoices()
		}, fakeScopes{err: errBoom}, errBoom},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			clients, secrets := newFakeClients(), &fakeSecrets{}
			uc := application.NewCreateClient(clients, &fakeIDs{ids: []string{portalID}}, secrets, &fakeHasher{}, tt.scopes, fakeClock{fixedTime})
			in := portalInput()
			tt.change(&in)
			if _, err := uc.Execute(t.Context(), in); !errors.Is(err, tt.want) {
				t.Errorf("Execute = %v, quer %v", err, tt.want)
			}
			if clients.writes != 0 || secrets.issued != 0 {
				t.Errorf("gravou %d vezes e gerou %d segredos com scope inválido", clients.writes, secrets.issued)
			}
		})
	}
}

func TestUpdateClientReplacesScopes(t *testing.T) {
	t.Parallel()

	clients := newFakeClients(newClient(t, tenantA, portalID, "Portal"))
	uc := application.NewUpdateClient(clients, fakeScopes{}, fakeClock{later})
	in := portalUpdate()
	in.AllowedScopes = readInvoices()
	out, err := uc.Execute(t.Context(), in)
	if err != nil || len(out.AllowedScopes) != 1 || len(out.DefaultScopes) != 0 {
		t.Fatalf("Execute = %+v, %v", out, err)
	}
	in.AllowedScopes = nil
	if out, err = uc.Execute(t.Context(), in); err != nil || len(out.AllowedScopes) != 0 {
		t.Errorf("Execute sem scopes = %+v, %v; quer a lista limpa", out, err)
	}
}

func TestUpdateClientWritesWhenOnlyScopesChange(t *testing.T) {
	t.Parallel()

	clients := newFakeClients(newClient(t, tenantA, portalID, "Portal"))
	uc := application.NewUpdateClient(clients, fakeScopes{}, fakeClock{later})
	in := portalUpdate()
	if _, err := uc.Execute(t.Context(), in); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	writes := clients.writes
	in.AllowedScopes = readInvoices()
	if _, err := uc.Execute(t.Context(), in); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if clients.writes != writes+1 {
		t.Errorf("gravações = %d, quer %d", clients.writes, writes+1)
	}
}

func TestUpdateClientRejectsInvalidScopes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		change func(*application.UpdateClientInput)
		scopes fakeScopes
		want   error
	}{
		{"malformado", func(in *application.UpdateClientInput) {
			in.DefaultScopes = []application.ScopeInput{{APIID: "billing", Permission: "x"}}
		}, fakeScopes{}, domain.ErrInvalidScope},
		{"padrão fora dos permitidos", func(in *application.UpdateClientInput) {
			in.DefaultScopes = readInvoices()
		}, fakeScopes{}, domain.ErrDefaultScopeNotAllowed},
		{"desconhecido", func(in *application.UpdateClientInput) {
			in.AllowedScopes = readInvoices()
		}, fakeScopes{err: application.ErrUnknownScope}, application.ErrUnknownScope},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			clients := newFakeClients(newClient(t, tenantA, portalID, "Portal"))
			in := portalUpdate()
			tt.change(&in)
			if _, err := application.NewUpdateClient(clients, tt.scopes, fakeClock{later}).Execute(t.Context(), in); !errors.Is(err, tt.want) {
				t.Errorf("Execute = %v, quer %v", err, tt.want)
			}
			if clients.writes != 0 {
				t.Errorf("gravou %d vezes com scope inválido", clients.writes)
			}
		})
	}
}
