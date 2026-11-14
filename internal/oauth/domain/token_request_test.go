package domain_test

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

func TestParseGrantTypeAcceptsClientCredentials(t *testing.T) {
	t.Parallel()

	grant, err := domain.ParseGrantType("client_credentials")
	if err != nil || grant != domain.GrantClientCredentials {
		t.Errorf("ParseGrantType = %q, %v", grant, err)
	}
}

func TestParseGrantTypeRejectsMissingAndUnsupported(t *testing.T) {
	t.Parallel()

	tests := []struct {
		raw  string
		want error
	}{
		{"", domain.ErrInvalidRequest},
		{"password", domain.ErrUnsupportedGrantType},
		{"implicit", domain.ErrUnsupportedGrantType},
		{"CLIENT_CREDENTIALS", domain.ErrUnsupportedGrantType},
	}
	for _, tt := range tests {
		if _, err := domain.ParseGrantType(tt.raw); !errors.Is(err, tt.want) {
			t.Errorf("ParseGrantType(%q) = %v, quer %v", tt.raw, err, tt.want)
		}
	}
}

func TestRequireGrantChecksTheClientGrants(t *testing.T) {
	t.Parallel()

	if err := domain.RequireGrant([]string{"authorization_code", "client_credentials"}, domain.GrantClientCredentials); err != nil {
		t.Errorf("RequireGrant com o grant permitido = %v", err)
	}
	for _, allowed := range [][]string{nil, {"authorization_code", "refresh_token"}} {
		if err := domain.RequireGrant(allowed, domain.GrantClientCredentials); !errors.Is(err, domain.ErrUnauthorizedClient) {
			t.Errorf("RequireGrant(%v) = %v, quer ErrUnauthorizedClient", allowed, err)
		}
	}
}

func TestParseScopeSplitsTokensOnSpaces(t *testing.T) {
	t.Parallel()

	tests := []struct {
		raw  string
		want []string
	}{
		{"", nil},
		{"invoices:read", []string{"invoices:read"}},
		{"invoices:write invoices:read", []string{"invoices:read", "invoices:write"}},
		{"invoices:read invoices:read", []string{"invoices:read"}},
		{"!#[]~", []string{"!#[]~"}},
	}
	for _, tt := range tests {
		scope, err := domain.ParseScope(tt.raw)
		if err != nil || !reflect.DeepEqual(scope.Tokens(), tt.want) {
			t.Errorf("ParseScope(%q) = %v, %v; quer %v", tt.raw, scope.Tokens(), err, tt.want)
		}
	}
}

func TestParseScopeRejectsWhatRFC6749Forbids(t *testing.T) {
	t.Parallel()

	tooMany := strings.TrimSpace(strings.Repeat("a ", domain.MaxScopeTokens+1))
	for _, raw := range []string{" ", "a  b", " a", "a ", "a\tb", `a"b`, `a\b`, "invoices:réad", tooMany} {
		if _, err := domain.ParseScope(raw); !errors.Is(err, domain.ErrInvalidScope) {
			t.Errorf("ParseScope(%q) = %v, quer ErrInvalidScope", raw, err)
		}
	}
}

func TestScopeIsWrittenBackSpaceSeparated(t *testing.T) {
	t.Parallel()

	scope, err := domain.NewScope([]string{"invoices:write", "invoices:read"})
	if err != nil {
		t.Fatalf("NewScope: %v", err)
	}
	if got := scope.String(); got != "invoices:read invoices:write" {
		t.Errorf("String = %q", got)
	}
	if scope.IsEmpty() {
		t.Error("IsEmpty = true num scope com tokens")
	}
	if empty, _ := domain.NewScope(nil); !empty.IsEmpty() || empty.String() != "" {
		t.Errorf("NewScope(nil) = %q, quer vazio", empty)
	}
}

func TestParseResourceAcceptsOneAbsoluteURI(t *testing.T) {
	t.Parallel()

	for _, raw := range []string{"https://billing.acme.com", "https://acme.com/billing?v=1", "urn:acme:billing"} {
		resource, err := domain.ParseResource([]string{raw})
		if err != nil || resource.String() != raw {
			t.Errorf("ParseResource(%q) = %q, %v", raw, resource, err)
		}
	}
}

func TestParseResourceRejectsWhatRFC8707Forbids(t *testing.T) {
	t.Parallel()

	tests := [][]string{
		nil,
		{""},
		{"billing"},
		{"/billing"},
		{"https://billing.acme.com#x"},
		{"https://billing.acme.com", "https://payments.acme.com"},
		{"https://bil ling.acme.com"},
		{"https://" + strings.Repeat("a", domain.MaxResourceLength)},
	}
	for _, values := range tests {
		if _, err := domain.ParseResource(values); !errors.Is(err, domain.ErrInvalidTarget) {
			t.Errorf("ParseResource(%q) = %v, quer ErrInvalidTarget", values, err)
		}
	}
}
