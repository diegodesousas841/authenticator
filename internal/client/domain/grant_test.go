package domain_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/client/domain"
)

func TestParseGrantTypesKeepsCanonicalOrder(t *testing.T) {
	t.Parallel()

	grants, err := domain.ParseGrantTypes([]string{"refresh_token", "client_credentials", "authorization_code"})
	if err != nil {
		t.Fatalf("ParseGrantTypes: %v", err)
	}
	want := []string{"authorization_code", "client_credentials", "refresh_token"}
	if got := grants.Strings(); !slices.Equal(got, want) {
		t.Errorf("Strings() = %v, quer %v", got, want)
	}
	if !grants.Has(domain.GrantRefreshToken) {
		t.Error("Has(refresh_token) = false")
	}
}

func TestParseGrantTypesRejectsInvalidList(t *testing.T) {
	t.Parallel()

	tests := []struct {
		raw  []string
		want error
	}{
		{nil, domain.ErrGrantTypesRequired},
		{[]string{"password"}, domain.ErrUnknownGrantType},
		{[]string{"implicit"}, domain.ErrUnknownGrantType},
		{[]string{"authorization_code", "authorization_code"}, domain.ErrDuplicateGrantType},
	}
	for _, tt := range tests {
		if _, err := domain.ParseGrantTypes(tt.raw); !errors.Is(err, tt.want) {
			t.Errorf("ParseGrantTypes(%v) = %v, quer %v", tt.raw, err, tt.want)
		}
	}
}
