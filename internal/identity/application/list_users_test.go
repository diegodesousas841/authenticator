package application_test

import (
	"errors"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/identity/application"
	"github.com/diegodesousas841/authenticator/internal/identity/domain"
)

func TestListUsersPagesByIDWithinTenant(t *testing.T) {
	t.Parallel()

	users := newFakeUsers(
		user(t, tenantA, caioID, "caio@acme.com"),
		user(t, tenantA, anaID, "ana@acme.com"),
		user(t, tenantB, beaID, "bea@beta.com"),
		user(t, tenantA, beaID, "bea@acme.com"),
	)
	uc := application.NewListUsers(users)

	first, err := uc.Execute(t.Context(), application.ListUsersInput{TenantID: tenantA, Limit: 2})
	if err != nil {
		t.Fatalf("primeira página: %v", err)
	}
	if got := emails(first.Users); len(got) != 2 || got[0] != "ana@acme.com" || got[1] != "bea@acme.com" || first.Next != beaID {
		t.Errorf("primeira página = %v, Next %q; quer ana e bea da acme, Next %s", got, first.Next, beaID)
	}

	last, err := uc.Execute(t.Context(), application.ListUsersInput{TenantID: tenantA, After: first.Next, Limit: 2})
	if err != nil {
		t.Fatalf("última página: %v", err)
	}
	if got := emails(last.Users); len(got) != 1 || got[0] != "caio@acme.com" || last.Next != "" {
		t.Errorf("última página = %v, Next %q; quer só caio, sem Next", got, last.Next)
	}
}

func TestListUsersAppliesDefaultAndMaxLimit(t *testing.T) {
	t.Parallel()

	tests := []struct{ limit, want int }{
		{0, application.DefaultUserLimit},
		{application.MaxUserLimit + 1, application.MaxUserLimit},
	}
	for _, tt := range tests {
		users := newFakeUsers()
		in := application.ListUsersInput{TenantID: tenantA, Limit: tt.limit}
		if _, err := application.NewListUsers(users).Execute(t.Context(), in); err != nil {
			t.Fatalf("Execute(Limit %d): %v", tt.limit, err)
		}
		// Um a mais, para saber se existe a próxima página.
		if users.lastLimit != tt.want+1 {
			t.Errorf("Limit %d pediu %d ao repositório, quer %d", tt.limit, users.lastLimit, tt.want+1)
		}
	}
}

func TestListUsersRejectsInvalidInput(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   application.ListUsersInput
		want error
	}{
		{application.ListUsersInput{TenantID: tenantA, Limit: -1}, application.ErrInvalidPagination},
		{application.ListUsersInput{TenantID: tenantA, After: "ana@acme.com"}, application.ErrInvalidPagination},
		{application.ListUsersInput{TenantID: "acme"}, domain.ErrInvalidTenantID},
	}
	for _, tt := range tests {
		if _, err := application.NewListUsers(newFakeUsers()).Execute(t.Context(), tt.in); !errors.Is(err, tt.want) {
			t.Errorf("Execute(%+v) = %v, quer %v", tt.in, err, tt.want)
		}
	}
}

func emails(users []application.UserOutput) []string {
	out := make([]string, 0, len(users))
	for _, user := range users {
		out = append(out, user.Email)
	}
	return out
}
