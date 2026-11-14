package client_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"

	clientapp "github.com/diegodesousas841/authenticator/internal/client/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
	"github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/client"
)

const (
	tenantID = "7c1d9e44-2f5b-4c8e-b1a7-3e9d5f2a6b02"
	portalID = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"
	apiID    = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a01"
)

var errBoom = errors.New("falha simulada")

// authenticateClient é o caso de uso de client feito de uma função.
type authenticateClient func(context.Context, clientapp.AuthenticateClientInput) (clientapp.ClientOutput, error)

func (f authenticateClient) Execute(ctx context.Context, in clientapp.AuthenticateClientInput) (clientapp.ClientOutput, error) {
	return f(ctx, in)
}

func returning(out clientapp.ClientOutput, err error) authenticateClient {
	return func(context.Context, clientapp.AuthenticateClientInput) (clientapp.ClientOutput, error) {
		return out, err
	}
}

func mustTenant(t *testing.T) domain.TenantID {
	t.Helper()
	id, err := domain.ParseTenantID(tenantID)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestAuthenticateReturnsTheClient(t *testing.T) {
	t.Parallel()

	var got clientapp.AuthenticateClientInput
	authenticator := client.NewAuthenticator(authenticateClient(
		func(_ context.Context, in clientapp.AuthenticateClientInput) (clientapp.ClientOutput, error) {
			got = in
			return clientapp.ClientOutput{
				ID:            portalID,
				GrantTypes:    []string{"client_credentials"},
				DefaultScopes: []clientapp.ScopeOutput{{APIID: apiID, Permission: "invoices:read"}},
			}, nil
		}))

	out, err := authenticator.Authenticate(t.Context(), mustTenant(t), application.ClientCredentials{ClientID: portalID, Secret: "s"})
	want := application.AuthenticatedClient{
		ID:            portalID,
		GrantTypes:    []string{"client_credentials"},
		DefaultScopes: []application.ClientScope{{APIID: apiID, Permission: "invoices:read"}},
	}
	if err != nil || !reflect.DeepEqual(out, want) {
		t.Errorf("Authenticate = %+v, %v; quer %+v", out, err, want)
	}
	if got != (clientapp.AuthenticateClientInput{TenantID: tenantID, ClientID: portalID, Secret: "s"}) {
		t.Errorf("pedido ao client = %+v", got)
	}
}

func TestAuthenticateTranslatesTheClientErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		cause error
		want  error
	}{
		{clientapp.ErrInvalidClient, application.ErrInvalidClient},
		{clientapp.ErrTenantNotFound, application.ErrTenantNotFound},
	}
	for _, tt := range tests {
		authenticator := client.NewAuthenticator(returning(clientapp.ClientOutput{}, fmt.Errorf("contexto: %w", tt.cause)))
		_, err := authenticator.Authenticate(t.Context(), mustTenant(t), application.ClientCredentials{})
		if !errors.Is(err, tt.want) {
			t.Errorf("Authenticate com %v = %v, quer %v", tt.cause, err, tt.want)
		}
	}
}

func TestAuthenticatePropagatesOtherErrors(t *testing.T) {
	t.Parallel()

	authenticator := client.NewAuthenticator(returning(clientapp.ClientOutput{}, errBoom))
	_, err := authenticator.Authenticate(t.Context(), mustTenant(t), application.ClientCredentials{})
	if !errors.Is(err, errBoom) || errors.Is(err, application.ErrInvalidClient) {
		t.Errorf("Authenticate = %v, quer errBoom, sem ErrInvalidClient", err)
	}
}
