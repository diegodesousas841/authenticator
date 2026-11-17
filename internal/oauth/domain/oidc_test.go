package domain_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

func TestScopeIdentityKeepsTheOIDCScopesOnlyWithOpenID(t *testing.T) {
	t.Parallel()

	tests := []struct {
		raw, want string
	}{
		{"openid profile email invoices:read", "email openid profile"},
		{"openid invoices:read", "openid"},
		{"profile email invoices:read", ""},
		{"invoices:read", ""},
		{"", ""},
	}
	for _, tt := range tests {
		scope := mustScope(t, tt.raw)
		if got := scope.Identity().String(); got != tt.want {
			t.Errorf("Identity(%q) = %q, quer %q", tt.raw, got, tt.want)
		}
		if got := scope.HasOpenID(); got != strings.Contains(tt.raw, "openid") {
			t.Errorf("HasOpenID(%q) = %v", tt.raw, got)
		}
	}
}

func TestScopePermissionsDropOnlyTheOIDCScopes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		raw, want string
	}{
		{"openid profile email invoices:read", "invoices:read"},
		{"openid", ""},
		{"profile invoices:read", "invoices:read profile"},
	}
	for _, tt := range tests {
		if got := mustScope(t, tt.raw).Permissions().String(); got != tt.want {
			t.Errorf("Permissions(%q) = %q, quer %q", tt.raw, got, tt.want)
		}
	}
}

func TestScopeUnionSortsWithoutRepetition(t *testing.T) {
	t.Parallel()

	got := mustScope(t, "openid invoices:read").Union(mustScope(t, "invoices:read email"))
	if got.String() != "email invoices:read openid" {
		t.Errorf("Union = %q", got)
	}
	if got := (domain.Scope{}).Union(domain.Scope{}); !got.IsEmpty() {
		t.Errorf("Union de vazios = %q", got)
	}
}

func TestChooseResourceFallsBackToTheIssuerOnlyWithOpenID(t *testing.T) {
	t.Parallel()

	_, issuer, _, _ := clientCredentialsParts(t)
	resource, err := domain.ChooseResource(nil, mustScope(t, "openid"), issuer)
	if err != nil || resource != issuer.AsResource() || resource.String() != "https://auth.acme.com/t/acme" {
		t.Errorf("ChooseResource sem resource com openid = %q, %v", resource, err)
	}
	resource, err = domain.ChooseResource([]string{billingAt}, mustScope(t, "openid"), issuer)
	if err != nil || resource.String() != billingAt {
		t.Errorf("ChooseResource com resource = %q, %v", resource, err)
	}
	if _, err := domain.ChooseResource(nil, mustScope(t, "invoices:read"), issuer); !errors.Is(err, domain.ErrInvalidTarget) {
		t.Errorf("ChooseResource sem resource nem openid = %v, quer ErrInvalidTarget", err)
	}
}

func TestParseNonceAcceptsVisibleASCIIUpToTheLimit(t *testing.T) {
	t.Parallel()

	if nonce, err := domain.ParseNonce("n-0S6_WzA2Mj"); err != nil || nonce.String() != "n-0S6_WzA2Mj" {
		t.Errorf("ParseNonce = %q, %v", nonce, err)
	}
	if nonce, err := domain.ParseNonce(""); err != nil || nonce.String() != "" {
		t.Errorf("ParseNonce vazio = %q, %v", nonce, err)
	}
	for _, raw := range []string{strings.Repeat("n", domain.MaxNonceLength+1), "a\nb"} {
		if _, err := domain.ParseNonce(raw); !errors.Is(err, domain.ErrInvalidRequest) {
			t.Errorf("ParseNonce(%q) = %v, quer ErrInvalidRequest", raw, err)
		}
	}
}

func TestIssueCodeKeepsTheNonce(t *testing.T) {
	t.Parallel()

	req := consentedRequest(t)
	nonce, err := domain.ParseNonce("abc")
	if err != nil {
		t.Fatal(err)
	}
	req.Params.Nonce = nonce
	code, err := domain.IssueCode(req, hashOf(t, opaqueD), startedAt)
	if err != nil || code.Nonce != nonce {
		t.Errorf("IssueCode = %+v, %v; quer o nonce do pedido", code, err)
	}
}

func TestNewIDTokenIdentifiesTheUserToTheClient(t *testing.T) {
	t.Parallel()

	_, issuer, _, _ := clientCredentialsParts(t)
	nonce, err := domain.ParseNonce("abc")
	if err != nil {
		t.Fatal(err)
	}
	now := startedAt.Add(90*time.Second + 500*time.Millisecond)
	token := domain.NewIDToken(issuer, anaID, portalID, startedAt, nonce, now)
	if token.Issuer != issuer || token.Subject != anaID || token.Audience != portalID || token.Nonce != nonce ||
		!token.AuthTime.Equal(startedAt) || !token.IssuedAt.Equal(now.Truncate(time.Second)) ||
		!token.ExpiresAt.Equal(now.Truncate(time.Second).Add(domain.IDTokenLifetime)) {
		t.Errorf("id_token = %+v", token)
	}
}
