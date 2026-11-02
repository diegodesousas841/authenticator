package application_test

import (
	"errors"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/identity/application"
	"github.com/diegodesousas841/authenticator/internal/identity/domain"
)

func TestGetUserReturnsUser(t *testing.T) {
	t.Parallel()

	uc := application.NewGetUser(newFakeUsers(user(t, tenantA, anaID, "ana@acme.com")))

	out, err := uc.Execute(t.Context(), application.GetUserInput{TenantID: tenantA, ID: anaID})
	if err != nil || out.ID != anaID || out.Email != "ana@acme.com" {
		t.Errorf("Execute = %+v, %v; quer ana@acme.com", out, err)
	}
}

func TestGetUserFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   application.GetUserInput
		want error
	}{
		{application.GetUserInput{TenantID: tenantA, ID: beaID}, application.ErrUserNotFound},
		// O usuário existe, mas é de outro tenant.
		{application.GetUserInput{TenantID: tenantB, ID: anaID}, application.ErrUserNotFound},
		{application.GetUserInput{TenantID: tenantA, ID: "ana"}, domain.ErrInvalidUserID},
		{application.GetUserInput{TenantID: "acme", ID: anaID}, domain.ErrInvalidTenantID},
	}
	uc := application.NewGetUser(newFakeUsers(user(t, tenantA, anaID, "ana@acme.com")))
	for _, tt := range tests {
		if _, err := uc.Execute(t.Context(), tt.in); !errors.Is(err, tt.want) {
			t.Errorf("Execute(%+v) = %v, quer %v", tt.in, err, tt.want)
		}
	}
}
