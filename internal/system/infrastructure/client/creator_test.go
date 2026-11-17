package client_test

import (
	"context"
	"reflect"
	"testing"

	clientapp "github.com/diegodesousas841/authenticator/internal/client/application"
	"github.com/diegodesousas841/authenticator/internal/system/application"
	"github.com/diegodesousas841/authenticator/internal/system/infrastructure/client"
)

type createClient func(context.Context, clientapp.CreateClientInput) (clientapp.CreateClientOutput, error)

func (f createClient) Execute(ctx context.Context, in clientapp.CreateClientInput) (clientapp.CreateClientOutput, error) {
	return f(ctx, in)
}

func TestCreateMachineIsAConfidentialClientCredentialsClient(t *testing.T) {
	t.Parallel()

	var got clientapp.CreateClientInput
	creator := client.NewCreator(createClient(func(_ context.Context, in clientapp.CreateClientInput) (clientapp.CreateClientOutput, error) {
		got = in
		return clientapp.CreateClientOutput{Client: clientapp.ClientOutput{ID: "c-1"}, Secret: "segredo"}, nil
	}))
	credentials, err := creator.CreateMachine(t.Context(), "t-1", "Automação", []application.Permission{{APIID: "api-1", Name: "admin"}})
	if err != nil || credentials != (application.ClientCredentials{ID: "c-1", Secret: "segredo"}) {
		t.Errorf("CreateMachine = %+v, %v", credentials, err)
	}
	scopes := []clientapp.ScopeInput{{APIID: "api-1", Permission: "admin"}}
	want := clientapp.CreateClientInput{
		TenantID: "t-1", Name: "Automação", Type: "confidential", GrantTypes: []string{"client_credentials"}, RedirectURIs: []string{},
		AllowedScopes: scopes, DefaultScopes: scopes,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("pedido = %+v\nquer %+v", got, want)
	}
}
