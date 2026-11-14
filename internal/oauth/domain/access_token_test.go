package domain_test

import (
	"errors"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

const (
	jtiOne    = "3d9c1b2a-8e7f-4a6b-9c5d-0e1f2a3b4c5d"
	portalID  = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"
	billingAt = "https://billing.acme.com"
)

func clientCredentialsParts(t *testing.T) (domain.TokenID, domain.Issuer, domain.Resource, domain.Scope) {
	t.Helper()

	id, err := domain.ParseTokenID(jtiOne)
	if err != nil {
		t.Fatalf("ParseTokenID: %v", err)
	}
	base, err := domain.ParseIssuerBase("https://auth.acme.com")
	if err != nil {
		t.Fatalf("ParseIssuerBase: %v", err)
	}
	audience, err := domain.ParseResource([]string{billingAt})
	if err != nil {
		t.Fatalf("ParseResource: %v", err)
	}
	scope, err := domain.ParseScope("invoices:read")
	if err != nil {
		t.Fatalf("ParseScope: %v", err)
	}
	return id, base.ForTenant("acme"), audience, scope
}

func TestParseTokenIDAcceptsOnlyCanonicalUUID(t *testing.T) {
	t.Parallel()

	if id, err := domain.ParseTokenID(jtiOne); err != nil || id.String() != jtiOne {
		t.Errorf("ParseTokenID = %q, %v", id, err)
	}
	for _, raw := range []string{"", "jti", "3D9C1B2A-8E7F-4A6B-9C5D-0E1F2A3B4C5D"} {
		if _, err := domain.ParseTokenID(raw); !errors.Is(err, domain.ErrInvalidTokenID) {
			t.Errorf("ParseTokenID(%q) = %v, quer ErrInvalidTokenID", raw, err)
		}
	}
}

func TestClientCredentialsTokenHasTheRFC9068Claims(t *testing.T) {
	t.Parallel()

	id, issuer, audience, scope := clientCredentialsParts(t)
	now := time.Date(2026, 11, 14, 12, 0, 0, 999_000_000, time.UTC)
	token, err := domain.NewClientCredentialsToken(id, issuer, portalID, audience, scope, now)
	if err != nil {
		t.Fatalf("NewClientCredentialsToken: %v", err)
	}

	issuedAt := time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
	want := domain.AccessToken{
		ID: id, Issuer: issuer, Subject: portalID, Audience: audience, ClientID: portalID, Scope: scope,
		IssuedAt: issuedAt, ExpiresAt: issuedAt.Add(domain.AccessTokenLifetime),
	}
	if token.ID != want.ID || token.Issuer != want.Issuer || token.Subject != want.Subject ||
		token.Audience != want.Audience || token.ClientID != want.ClientID || token.Scope.String() != want.Scope.String() ||
		!token.IssuedAt.Equal(want.IssuedAt) || !token.ExpiresAt.Equal(want.ExpiresAt) {
		t.Errorf("token = %+v, quer %+v", token, want)
	}
	if got := token.ExpiresIn(); got != domain.AccessTokenLifetime {
		t.Errorf("ExpiresIn = %s, quer %s", got, domain.AccessTokenLifetime)
	}
}

func TestClientCredentialsTokenNeedsAPermission(t *testing.T) {
	t.Parallel()

	id, issuer, audience, _ := clientCredentialsParts(t)
	_, err := domain.NewClientCredentialsToken(id, issuer, portalID, audience, domain.Scope{}, time.Now())
	if !errors.Is(err, domain.ErrInvalidScope) {
		t.Errorf("NewClientCredentialsToken sem permissões = %v, quer ErrInvalidScope", err)
	}
}

func TestClientCredentialsTokenNeedsAClient(t *testing.T) {
	t.Parallel()

	id, issuer, audience, scope := clientCredentialsParts(t)
	if _, err := domain.NewClientCredentialsToken(id, issuer, "", audience, scope, time.Now()); err == nil {
		t.Error("NewClientCredentialsToken aceitou um client vazio")
	}
}

func TestSignedKeysOutliveTheAccessToken(t *testing.T) {
	t.Parallel()

	if domain.MaxSignedTokenLifetime < domain.AccessTokenLifetime {
		t.Errorf("MaxSignedTokenLifetime = %s, menor que a vida do access token, %s",
			domain.MaxSignedTokenLifetime, domain.AccessTokenLifetime)
	}
}
