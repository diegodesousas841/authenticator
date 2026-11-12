package application_test

import (
	"errors"
	"reflect"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/client/application"
	"github.com/diegodesousas841/authenticator/internal/client/domain"
)

func portalInput() application.CreateClientInput {
	return application.CreateClientInput{
		TenantID:     tenantA,
		Name:         " Portal da Acme ",
		Type:         "confidential",
		GrantTypes:   []string{"client_credentials", "authorization_code"},
		RedirectURIs: []string{callback},
	}
}

// O segredo sai em texto uma única vez, na resposta; o que fica gravado é só
// o hash.
func TestCreateConfidentialClientReturnsSecretOnce(t *testing.T) {
	t.Parallel()

	clients, secrets := newFakeClients(), &fakeSecrets{}
	uc := application.NewCreateClient(clients, &fakeIDs{ids: []string{portalID}}, secrets, &fakeHasher{}, fakeScopes{}, fakeClock{fixedTime})

	out, err := uc.Execute(t.Context(), portalInput())
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	want := application.ClientOutput{
		ID: portalID, TenantID: tenantA, Name: "Portal da Acme", Type: "confidential",
		GrantTypes:   []string{"authorization_code", "client_credentials"},
		RedirectURIs: []string{callback}, CreatedAt: fixedTime, UpdatedAt: fixedTime,
	}
	if !reflect.DeepEqual(out.Client, want) || out.Secret != issued(1) {
		t.Errorf("Execute = %+v, quer %+v e o segredo %s", out, want, issued(1))
	}
	if len(clients.clients) != 1 {
		t.Fatalf("gravou %d clients, quer 1", len(clients.clients))
	}
	saved := clients.clients[0].ValidSecrets(fixedTime)
	if len(saved) != 1 || saved[0].Encoded() != fakeHash(issued(1)) {
		t.Errorf("segredos gravados = %v, quer só o hash do segredo entregue", saved)
	}
}

func TestCreatePublicClientHasNoSecret(t *testing.T) {
	t.Parallel()

	in := portalInput()
	in.Type, in.GrantTypes = "public", []string{"authorization_code", "refresh_token"}
	clients, secrets := newFakeClients(), &fakeSecrets{}
	uc := application.NewCreateClient(clients, &fakeIDs{ids: []string{spaID}}, secrets, &fakeHasher{}, fakeScopes{}, fakeClock{fixedTime})

	out, err := uc.Execute(t.Context(), in)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if out.Secret != "" || secrets.issued != 0 || len(clients.clients[0].Secrets) != 0 {
		t.Errorf("client public saiu com segredo: %+v, %d gerados", out, secrets.issued)
	}
}

// A entrada é toda validada antes de gerar segredo e gravar.
func TestCreateClientRejectsInvalidInput(t *testing.T) {
	t.Parallel()

	tests := []struct {
		change func(*application.CreateClientInput)
		want   error
	}{
		{func(in *application.CreateClientInput) { in.TenantID = "acme" }, application.ErrTenantNotFound},
		{func(in *application.CreateClientInput) { in.Name = " " }, domain.ErrNameRequired},
		{func(in *application.CreateClientInput) { in.Type = "private" }, domain.ErrInvalidClientType},
		{func(in *application.CreateClientInput) { in.GrantTypes = []string{"password"} }, domain.ErrUnknownGrantType},
		{func(in *application.CreateClientInput) { in.RedirectURIs = []string{"http://app.acme.com/cb"} }, domain.ErrInvalidRedirectURI},
		{func(in *application.CreateClientInput) { in.RedirectURIs = nil }, domain.ErrRedirectURIRequired},
	}
	for _, tt := range tests {
		in := portalInput()
		tt.change(&in)
		clients, secrets := newFakeClients(), &fakeSecrets{}
		uc := application.NewCreateClient(clients, &fakeIDs{ids: []string{portalID}}, secrets, &fakeHasher{}, fakeScopes{}, fakeClock{fixedTime})

		if _, err := uc.Execute(t.Context(), in); !errors.Is(err, tt.want) {
			t.Errorf("Execute = %v, quer %v", err, tt.want)
		}
		if secrets.issued != 0 || clients.writes != 0 {
			t.Errorf("Execute com %v gerou %d segredos e gravou %d vezes, quer nenhum", tt.want, secrets.issued, clients.writes)
		}
	}
}

func TestCreateClientRejectsUnknownTenant(t *testing.T) {
	t.Parallel()

	in := portalInput()
	in.TenantID = unknownTenant
	uc := application.NewCreateClient(newFakeClients(), &fakeIDs{ids: []string{portalID}}, &fakeSecrets{}, &fakeHasher{}, fakeScopes{}, fakeClock{fixedTime})

	if _, err := uc.Execute(t.Context(), in); !errors.Is(err, application.ErrTenantNotFound) {
		t.Errorf("Execute = %v, quer ErrTenantNotFound", err)
	}
}

func TestCreateClientFailsWhenDependencyFails(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		ids     *fakeIDs
		secrets *fakeSecrets
		hasher  *fakeHasher
	}{
		"ID":      {&fakeIDs{err: errBoom}, &fakeSecrets{}, &fakeHasher{}},
		"segredo": {&fakeIDs{ids: []string{portalID}}, &fakeSecrets{err: errBoom}, &fakeHasher{}},
		"hash":    {&fakeIDs{ids: []string{portalID}}, &fakeSecrets{}, &fakeHasher{err: errBoom}},
	}
	for name, tt := range tests {
		clients := newFakeClients()
		uc := application.NewCreateClient(clients, tt.ids, tt.secrets, tt.hasher, fakeScopes{}, fakeClock{fixedTime})

		if _, err := uc.Execute(t.Context(), portalInput()); !errors.Is(err, errBoom) {
			t.Errorf("falha no %s: Execute = %v, quer o erro da dependência", name, err)
		}
		if clients.writes != 0 {
			t.Errorf("falha no %s: gravou mesmo assim", name)
		}
	}
}
