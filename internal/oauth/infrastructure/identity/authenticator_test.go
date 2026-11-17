package identity_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	identityapp "github.com/diegodesousas841/authenticator/internal/identity/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
	"github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/identity"
)

const (
	tenantID = "7c1d9e44-2f5b-4c8e-b1a7-3e9d5f2a6b02"
	anaID    = "b2c3d4e5-f6a7-4b8c-9d0e-1f2a3b4c5d6e"
)

var errBoom = errors.New("falha simulada")

type authenticateUser func(context.Context, identityapp.AuthenticateUserInput) (identityapp.UserOutput, error)

func (f authenticateUser) Execute(ctx context.Context, in identityapp.AuthenticateUserInput) (identityapp.UserOutput, error) {
	return f(ctx, in)
}

func mustTenant(t *testing.T) domain.TenantID {
	t.Helper()
	id, err := domain.ParseTenantID(tenantID)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestAuthenticateReturnsTheUser(t *testing.T) {
	t.Parallel()

	var got identityapp.AuthenticateUserInput
	authenticator := identity.NewAuthenticator(authenticateUser(
		func(_ context.Context, in identityapp.AuthenticateUserInput) (identityapp.UserOutput, error) {
			got = in
			return identityapp.UserOutput{ID: anaID}, nil
		}))
	userID, err := authenticator.Authenticate(t.Context(), mustTenant(t), "ana@acme.com", "senha")
	if err != nil || userID != anaID {
		t.Errorf("Authenticate = %q, %v", userID, err)
	}
	if got != (identityapp.AuthenticateUserInput{TenantID: tenantID, Email: "ana@acme.com", Password: "senha"}) {
		t.Errorf("pedido ao identity = %+v", got)
	}
}

func TestAuthenticateTranslatesTheIdentityErrors(t *testing.T) {
	t.Parallel()

	tests := []struct{ cause, want error }{
		{identityapp.ErrInvalidCredentials, application.ErrInvalidCredentials},
		{identityapp.ErrTenantNotFound, application.ErrTenantNotFound},
		{errBoom, errBoom},
	}
	for _, tt := range tests {
		authenticator := identity.NewAuthenticator(authenticateUser(
			func(context.Context, identityapp.AuthenticateUserInput) (identityapp.UserOutput, error) {
				return identityapp.UserOutput{}, fmt.Errorf("contexto: %w", tt.cause)
			}))
		if _, err := authenticator.Authenticate(t.Context(), mustTenant(t), "a", "b"); !errors.Is(err, tt.want) {
			t.Errorf("Authenticate com %v = %v, quer %v", tt.cause, err, tt.want)
		}
	}
}
