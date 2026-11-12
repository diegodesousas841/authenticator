package domain_test

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/client/domain"
)

const (
	billingAPI  = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a01"
	paymentsAPI = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a02"
)

func scope(t *testing.T, api, permission string) domain.Scope {
	t.Helper()

	parsed, err := domain.NewScope(api, permission)
	if err != nil {
		t.Fatalf("NewScope: %v", err)
	}
	return parsed
}

func scopes(t *testing.T, list ...domain.Scope) domain.Scopes {
	t.Helper()

	parsed, err := domain.NewScopes(list)
	if err != nil {
		t.Fatalf("NewScopes: %v", err)
	}
	return parsed
}

func TestNewScopeKeepsAPIAndPermission(t *testing.T) {
	t.Parallel()

	got := scope(t, billingAPI, "invoices:read")
	if got.APIID() != billingAPI || got.Permission() != "invoices:read" {
		t.Errorf("Scope = %+v", got)
	}
}

func TestNewScopeRejectsInvalidScope(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct{ api, permission string }{
		{"billing", "invoices:read"},
		{billingAPI, "invoices"},
		{billingAPI, ""},
	} {
		if _, err := domain.NewScope(tt.api, tt.permission); !errors.Is(err, domain.ErrInvalidScope) {
			t.Errorf("NewScope(%q, %q) = %v, quer ErrInvalidScope", tt.api, tt.permission, err)
		}
	}
}

func TestNewScopesSortsByAPIAndPermission(t *testing.T) {
	t.Parallel()

	first := scope(t, billingAPI, "invoices:read")
	second := scope(t, billingAPI, "invoices:write")
	third := scope(t, paymentsAPI, "invoices:read")
	if got, want := scopes(t, third, second, first), (domain.Scopes{first, second, third}); !reflect.DeepEqual(got, want) {
		t.Errorf("NewScopes = %v, quer %v", got, want)
	}
	if got := scopes(t); got != nil {
		t.Errorf("NewScopes vazio = %v, quer nil", got)
	}
}

func TestNewScopesRejectsInvalidList(t *testing.T) {
	t.Parallel()

	read := scope(t, billingAPI, "invoices:read")
	if _, err := domain.NewScopes([]domain.Scope{read, read}); !errors.Is(err, domain.ErrDuplicateScope) {
		t.Errorf("com repetição = %v, quer ErrDuplicateScope", err)
	}
	many := make([]domain.Scope, domain.MaxClientScopes+1)
	if _, err := domain.NewScopes(many); !errors.Is(err, domain.ErrTooManyScopes) {
		t.Errorf("com %d itens = %v, quer ErrTooManyScopes", len(many), err)
	}
}

func TestNewClientScopesRequiresDefaultsToBeAllowed(t *testing.T) {
	t.Parallel()

	read := scopes(t, scope(t, billingAPI, "invoices:read"))
	write := scopes(t, scope(t, billingAPI, "invoices:write"))
	if got, err := domain.NewClientScopes(read, read); err != nil || !reflect.DeepEqual(got.Default, read) {
		t.Errorf("NewClientScopes = %+v, %v", got, err)
	}
	if _, err := domain.NewClientScopes(read, write); !errors.Is(err, domain.ErrDefaultScopeNotAllowed) {
		t.Errorf("NewClientScopes = %v, quer ErrDefaultScopeNotAllowed", err)
	}
}

func TestUpdateScopesChangesTheClient(t *testing.T) {
	t.Parallel()

	client := confidentialClient(t)
	allowed := scopes(t, scope(t, billingAPI, "invoices:read"))
	changed := domain.ClientScopes{Allowed: allowed, Default: allowed}
	later := createdAt.Add(time.Hour)
	client.UpdateScopes(changed, later)
	if !reflect.DeepEqual(client.Scopes, changed) || !client.UpdatedAt.Equal(later) {
		t.Errorf("Client = %+v", client)
	}
	client.UpdateScopes(changed, later.Add(time.Hour))
	if !client.UpdatedAt.Equal(later) {
		t.Errorf("UpdatedAt = %s, quer %s: nada mudou", client.UpdatedAt, later)
	}
}
