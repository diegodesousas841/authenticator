package domain_test

import (
	"testing"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

func TestIssuerBaseBuildsTheTenantIssuer(t *testing.T) {
	t.Parallel()

	tests := []struct {
		base string
		want string
	}{
		{"https://auth.acme.com", "https://auth.acme.com/t/acme"},
		{"https://auth.acme.com/", "https://auth.acme.com/t/acme"},
		{"https://acme.com/auth", "https://acme.com/auth/t/acme"},
		{"https://auth.acme.com:8443", "https://auth.acme.com:8443/t/acme"},
		{"http://localhost:8080", "http://localhost:8080/t/acme"},
		{"http://127.0.0.1:8080", "http://127.0.0.1:8080/t/acme"},
		{"http://[::1]:8080", "http://[::1]:8080/t/acme"},
	}
	for _, tt := range tests {
		base, err := domain.ParseIssuerBase(tt.base)
		if err != nil {
			t.Errorf("ParseIssuerBase(%q) = %v", tt.base, err)
			continue
		}
		if got := base.ForTenant("acme").String(); got != tt.want {
			t.Errorf("ParseIssuerBase(%q).ForTenant(acme) = %q, quer %q", tt.base, got, tt.want)
		}
	}
}

func TestParseIssuerBaseRejectsWhatOIDCForbids(t *testing.T) {
	t.Parallel()

	for _, raw := range []string{
		"",
		"auth.acme.com",
		"ftp://auth.acme.com",
		"http://auth.acme.com",
		"https://",
		"https://auth.acme.com?x=1",
		"https://auth.acme.com#frag",
		"https://user@auth.acme.com",
	} {
		if _, err := domain.ParseIssuerBase(raw); err == nil {
			t.Errorf("ParseIssuerBase(%q) aceitou uma base inválida para o issuer", raw)
		}
	}
}

func TestIssuerEndpointAppendsThePath(t *testing.T) {
	t.Parallel()

	base, err := domain.ParseIssuerBase("https://auth.acme.com")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := base.ForTenant("acme").Endpoint("/jwks.json"), "https://auth.acme.com/t/acme/jwks.json"; got != want {
		t.Errorf("Endpoint = %q, quer %q", got, want)
	}
}
