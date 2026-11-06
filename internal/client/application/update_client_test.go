package application_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/client/application"
	"github.com/diegodesousas841/authenticator/internal/client/domain"
)

var later = fixedTime.Add(time.Hour)

const newCallback = "https://novo.acme.com/callback"

func portalUpdate() application.UpdateClientInput {
	return application.UpdateClientInput{
		TenantID: tenantA, ID: portalID, Name: " Portal Novo ", RedirectURIs: []string{newCallback},
	}
}

func TestUpdateClientSavesNameAndRedirectURIs(t *testing.T) {
	t.Parallel()

	clients := newFakeClients(newClient(t, tenantA, portalID, "Portal"))
	out, err := application.NewUpdateClient(clients, fakeScopes{}, fakeClock{later}).Execute(t.Context(), portalUpdate())
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if out.Name != "Portal Novo" || !slices.Equal(out.RedirectURIs, []string{newCallback}) || !out.UpdatedAt.Equal(later) {
		t.Errorf("Execute = %+v, quer Portal Novo com a URI nova, atualizado em %s", out, later)
	}
	if saved := clients.saved(t, portalID); saved.Name.String() != "Portal Novo" {
		t.Errorf("nome gravado = %q, quer Portal Novo", saved.Name)
	}
}

// Sem mudança, o caso de uso não grava, como as mudanças de status do tenant.
func TestUpdateClientWithoutChangesDoesNotWrite(t *testing.T) {
	t.Parallel()

	clients := newFakeClients(newClient(t, tenantA, portalID, "Portal"))
	in := application.UpdateClientInput{TenantID: tenantA, ID: portalID, Name: "Portal", RedirectURIs: []string{callback}}
	out, err := application.NewUpdateClient(clients, fakeScopes{}, fakeClock{later}).Execute(t.Context(), in)
	if err != nil || !out.UpdatedAt.Equal(fixedTime) {
		t.Errorf("Execute = %+v, %v; quer sem mudar UpdatedAt", out, err)
	}
	if clients.writes != 0 {
		t.Errorf("gravou %d vezes, quer 0", clients.writes)
	}
}

func TestUpdateClientRejectsInvalidInput(t *testing.T) {
	t.Parallel()

	tests := []struct {
		change func(*application.UpdateClientInput)
		want   error
	}{
		{func(in *application.UpdateClientInput) { in.Name = " " }, domain.ErrNameRequired},
		{func(in *application.UpdateClientInput) { in.RedirectURIs = []string{"http://app.acme.com/cb"} }, domain.ErrInvalidRedirectURI},
		// O Portal usa authorization_code, que exige ao menos uma URI.
		{func(in *application.UpdateClientInput) { in.RedirectURIs = nil }, domain.ErrRedirectURIRequired},
		{func(in *application.UpdateClientInput) { in.ID = batchID }, application.ErrClientNotFound},
		{func(in *application.UpdateClientInput) { in.TenantID = tenantB }, application.ErrClientNotFound},
		{func(in *application.UpdateClientInput) { in.ID = "portal" }, application.ErrClientNotFound},
		{func(in *application.UpdateClientInput) { in.TenantID = "acme" }, application.ErrTenantNotFound},
	}
	for _, tt := range tests {
		in := portalUpdate()
		tt.change(&in)
		clients := newFakeClients(newClient(t, tenantA, portalID, "Portal"))

		if _, err := application.NewUpdateClient(clients, fakeScopes{}, fakeClock{later}).Execute(t.Context(), in); !errors.Is(err, tt.want) {
			t.Errorf("Execute = %v, quer %v", err, tt.want)
		}
		if clients.writes != 0 {
			t.Errorf("Execute com %v gravou %d vezes, quer nenhuma", tt.want, clients.writes)
		}
	}
}

// Outra requisição muda o client entre a leitura e a gravação: o caso de uso
// não grava por cima dela.
func TestUpdateClientDoesNotOverwriteConcurrentChange(t *testing.T) {
	t.Parallel()

	clients := newFakeClients(newClient(t, tenantA, portalID, "Portal"))
	concurrent, err := domain.NewName("Portal Concorrente")
	if err != nil {
		t.Fatalf("NewName: %v", err)
	}
	clients.afterFind = func() {
		clients.clients[0].Name = concurrent
		clients.clients[0].UpdatedAt = fixedTime.Add(time.Minute)
	}

	_, err = application.NewUpdateClient(clients, fakeScopes{}, fakeClock{later}).Execute(t.Context(), portalUpdate())
	if !errors.Is(err, application.ErrClientConflict) {
		t.Errorf("Execute = %v, quer ErrClientConflict", err)
	}
	if saved := clients.saved(t, portalID); saved.Name != concurrent {
		t.Errorf("nome gravado = %q, quer o da outra requisição", saved.Name)
	}
}
