package identity_test

import (
	"context"
	"errors"
	"testing"
	"time"

	identityapp "github.com/diegodesousas841/authenticator/internal/identity/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/identity"
)

type getUser func(context.Context, identityapp.GetUserInput) (identityapp.UserOutput, error)

func (f getUser) Execute(ctx context.Context, in identityapp.GetUserInput) (identityapp.UserOutput, error) {
	return f(ctx, in)
}

func TestProfilesFindReturnsTheProfile(t *testing.T) {
	t.Parallel()

	updated := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	var got identityapp.GetUserInput
	profiles := identity.NewProfiles(getUser(func(_ context.Context, in identityapp.GetUserInput) (identityapp.UserOutput, error) {
		got = in
		return identityapp.UserOutput{ID: anaID, Name: "Ana", Email: "ana@acme.com", UpdatedAt: updated}, nil
	}))
	profile, err := profiles.Find(t.Context(), mustTenant(t), anaID)
	if err != nil || profile != (application.UserProfile{Name: "Ana", Email: "ana@acme.com", UpdatedAt: updated}) {
		t.Errorf("Find = %+v, %v", profile, err)
	}
	if got != (identityapp.GetUserInput{TenantID: tenantID, ID: anaID}) {
		t.Errorf("pedido = %+v", got)
	}
}

func TestProfilesFindTranslatesErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		err, want error
	}{
		{identityapp.ErrUserNotFound, application.ErrProfileNotFound},
		{identityapp.ErrTenantNotFound, application.ErrProfileNotFound},
		{errBoom, errBoom},
	}
	for _, tt := range tests {
		profiles := identity.NewProfiles(getUser(func(context.Context, identityapp.GetUserInput) (identityapp.UserOutput, error) {
			return identityapp.UserOutput{}, tt.err
		}))
		if _, err := profiles.Find(t.Context(), mustTenant(t), anaID); !errors.Is(err, tt.want) {
			t.Errorf("Find com %v = %v, quer %v", tt.err, err, tt.want)
		}
	}
}
