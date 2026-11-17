package identity_test

import (
	"context"
	"errors"
	"testing"

	identityapp "github.com/diegodesousas841/authenticator/internal/identity/application"
	"github.com/diegodesousas841/authenticator/internal/system/infrastructure/identity"
)

type registerUser func(context.Context, identityapp.RegisterUserInput) (identityapp.UserOutput, error)

func (f registerUser) Execute(ctx context.Context, in identityapp.RegisterUserInput) (identityapp.UserOutput, error) {
	return f(ctx, in)
}

func TestRegisterReturnsTheUserIDAndKeepsTheError(t *testing.T) {
	t.Parallel()

	var got identityapp.RegisterUserInput
	registrar := identity.NewRegistrar(registerUser(func(_ context.Context, in identityapp.RegisterUserInput) (identityapp.UserOutput, error) {
		got = in
		return identityapp.UserOutput{ID: "u-1"}, nil
	}))
	id, err := registrar.Register(t.Context(), "t-1", "root@acme.com", "Root", "senha")
	if err != nil || id != "u-1" || got != (identityapp.RegisterUserInput{TenantID: "t-1", Email: "root@acme.com", Name: "Root", Password: "senha"}) {
		t.Errorf("Register = %q, %v; pedido %+v", id, err, got)
	}

	refused := identity.NewRegistrar(registerUser(func(context.Context, identityapp.RegisterUserInput) (identityapp.UserOutput, error) {
		return identityapp.UserOutput{}, identityapp.ErrEmailTaken
	}))
	if _, err := refused.Register(t.Context(), "t-1", "root@acme.com", "Root", "senha"); !errors.Is(err, identityapp.ErrEmailTaken) {
		t.Errorf("Register = %v, quer o erro do identity", err)
	}
}
