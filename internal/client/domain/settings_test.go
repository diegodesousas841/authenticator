package domain_test

import (
	"errors"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/client/domain"
)

const callback = "https://app.acme.com/callback"

func TestNewSettingsAcceptsValidCombinations(t *testing.T) {
	t.Parallel()

	tests := []struct {
		clientType string
		grants     []string
		uris       []string
	}{
		{"confidential", []string{"client_credentials"}, nil},
		{"confidential", []string{"authorization_code", "refresh_token", "client_credentials"}, []string{callback}},
		{"public", []string{"authorization_code", "refresh_token"}, []string{callback}},
	}
	for _, tt := range tests {
		if _, err := newSettings(t, tt.clientType, tt.grants, tt.uris); err != nil {
			t.Errorf("NewSettings(%s, %v, %v): %v", tt.clientType, tt.grants, tt.uris, err)
		}
	}
}

func TestNewSettingsRejectsInvalidCombinations(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		clientType string
		grants     []string
		uris       []string
		want       error
	}{
		"público com client_credentials":       {"public", []string{"client_credentials"}, nil, domain.ErrPublicClientCredentialsNotAllowed},
		"authorization_code sem URI":           {"confidential", []string{"authorization_code"}, nil, domain.ErrRedirectURIRequired},
		"URI sem authorization_code":           {"confidential", []string{"client_credentials"}, []string{callback}, domain.ErrRedirectURINotAllowed},
		"refresh_token sem authorization_code": {"confidential", []string{"client_credentials", "refresh_token"}, nil, domain.ErrRefreshTokenRequiresAuthorizationCode},
	}
	for name, tt := range tests {
		if _, err := newSettings(t, tt.clientType, tt.grants, tt.uris); !errors.Is(err, tt.want) {
			t.Errorf("%s: NewSettings = %v, quer %v", name, err, tt.want)
		}
	}
}

func newSettings(t *testing.T, clientType string, grants, uris []string) (domain.Settings, error) {
	t.Helper()

	parsedType, err := domain.ParseClientType(clientType)
	if err != nil {
		t.Fatalf("ParseClientType: %v", err)
	}
	parsedGrants, err := domain.ParseGrantTypes(grants)
	if err != nil {
		t.Fatalf("ParseGrantTypes: %v", err)
	}
	parsedURIs, err := domain.NewRedirectURIs(uris)
	if err != nil {
		t.Fatalf("NewRedirectURIs: %v", err)
	}
	return domain.NewSettings(parsedType, parsedGrants, parsedURIs)
}
