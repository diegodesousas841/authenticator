package client_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"

	clientapp "github.com/diegodesousas841/authenticator/internal/client/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/client"
)

type getClient func(context.Context, clientapp.GetClientInput) (clientapp.ClientOutput, error)

func (f getClient) Execute(ctx context.Context, in clientapp.GetClientInput) (clientapp.ClientOutput, error) {
	return f(ctx, in)
}

func TestDirectoryFindsTheClient(t *testing.T) {
	t.Parallel()

	var got clientapp.GetClientInput
	directory := client.NewDirectory(getClient(func(_ context.Context, in clientapp.GetClientInput) (clientapp.ClientOutput, error) {
		got = in
		return clientapp.ClientOutput{
			ID: portalID, Name: "SPA", Type: "public", GrantTypes: []string{"authorization_code"},
			RedirectURIs:  []string{"https://app.acme.com/cb"},
			AllowedScopes: []clientapp.ScopeOutput{{APIID: apiID, Permission: "invoices:read"}},
		}, nil
	}))

	out, err := directory.Find(t.Context(), mustTenant(t), portalID)
	want := application.ClientInfo{
		ID: portalID, Name: "SPA", Type: "public", GrantTypes: []string{"authorization_code"},
		RedirectURIs:  []string{"https://app.acme.com/cb"},
		AllowedScopes: []application.ClientScope{{APIID: apiID, Permission: "invoices:read"}},
	}
	if err != nil || !reflect.DeepEqual(out, want) {
		t.Errorf("Find = %+v, %v\nquer %+v", out, err, want)
	}
	if got != (clientapp.GetClientInput{TenantID: tenantID, ID: portalID}) {
		t.Errorf("pedido ao client = %+v", got)
	}
}

func TestDirectoryTranslatesTheClientErrors(t *testing.T) {
	t.Parallel()

	tests := []struct{ cause, want error }{
		{clientapp.ErrClientNotFound, application.ErrInvalidClient},
		{clientapp.ErrTenantNotFound, application.ErrTenantNotFound},
		{errBoom, errBoom},
	}
	for _, tt := range tests {
		directory := client.NewDirectory(getClient(func(context.Context, clientapp.GetClientInput) (clientapp.ClientOutput, error) {
			return clientapp.ClientOutput{}, fmt.Errorf("contexto: %w", tt.cause)
		}))
		if _, err := directory.Find(t.Context(), mustTenant(t), "x"); !errors.Is(err, tt.want) {
			t.Errorf("Find com %v = %v, quer %v", tt.cause, err, tt.want)
		}
	}
}
