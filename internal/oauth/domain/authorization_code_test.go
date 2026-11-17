package domain_test

import (
	"errors"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// consentedRequest é um pedido com login de ana e as permissões do token dos
// testes.
func consentedRequest(t *testing.T) domain.AuthorizationRequest {
	t.Helper()
	req := newRequest(t)
	req.Authenticate(anaID, startedAt)
	_, _, _, scope := clientCredentialsParts(t)
	if err := req.AwaitConsent(scope, hashOf(t, opaqueB)); err != nil {
		t.Fatal(err)
	}
	return req
}

func issue(t *testing.T) domain.AuthorizationCode {
	t.Helper()
	code, err := domain.IssueCode(consentedRequest(t), hashOf(t, opaqueD), startedAt)
	if err != nil {
		t.Fatalf("IssueCode = %v", err)
	}
	return code
}

func TestIssueCodeKeepsWhatTheRequestDecided(t *testing.T) {
	t.Parallel()

	req, code := consentedRequest(t), issue(t)
	if code.ClientID != portalID || code.UserID != anaID || code.RedirectURI != req.Params.RedirectURI ||
		code.Resource != req.Params.Resource || code.Scope.String() != req.Granted.String() ||
		!code.ExpiresAt.Equal(startedAt.Add(domain.AuthorizationCodeLifetime)) || code.Hash != hashOf(t, opaqueD) {
		t.Errorf("código = %+v", code)
	}
}

func TestIssueCodeNeedsAUserAndAPermission(t *testing.T) {
	t.Parallel()

	if _, err := domain.IssueCode(newRequest(t), hashOf(t, opaqueD), startedAt); err == nil {
		t.Error("IssueCode aceitou um pedido sem usuário")
	}
	req := newRequest(t)
	req.Authenticate(anaID, startedAt)
	if _, err := domain.IssueCode(req, hashOf(t, opaqueD), startedAt); !errors.Is(err, domain.ErrInvalidScope) {
		t.Errorf("IssueCode sem permissões = %v, quer ErrInvalidScope", err)
	}
}

func TestRedeemChecksClientRedirectAndPKCE(t *testing.T) {
	t.Parallel()

	code := issue(t)
	redirect := code.RedirectURI.String()
	if err := code.Redeem(portalID, redirect, rfcVerifier, startedAt.Add(time.Second)); err != nil {
		t.Errorf("Redeem certo = %v", err)
	}
	tests := []struct {
		name                         string
		clientID, redirect, verifier string
		at                           time.Time
	}{
		{"outro client", "outro", redirect, rfcVerifier, startedAt},
		{"outro redirect_uri", portalID, redirect + "x", rfcVerifier, startedAt},
		{"sem redirect_uri", portalID, "", rfcVerifier, startedAt},
		{"verifier errado", portalID, redirect, rfcChallenge, startedAt},
		{"vencido", portalID, redirect, rfcVerifier, startedAt.Add(domain.AuthorizationCodeLifetime)},
	}
	for _, tt := range tests {
		if err := code.Redeem(tt.clientID, tt.redirect, tt.verifier, tt.at); !errors.Is(err, domain.ErrInvalidGrant) {
			t.Errorf("%s: Redeem = %v, quer ErrInvalidGrant", tt.name, err)
		}
	}
}

func TestAuthorizationCodeTokenIsTheUsers(t *testing.T) {
	t.Parallel()

	id, issuer, _, _ := clientCredentialsParts(t)
	code := issue(t)
	token, err := domain.NewAuthorizationCodeToken(id, issuer, code, startedAt)
	if err != nil || token.Subject != anaID || token.ClientID != portalID || token.Audience != code.Resource ||
		token.Scope.String() != code.Scope.String() {
		t.Errorf("NewAuthorizationCodeToken = %+v, %v", token, err)
	}
}

func TestLoginSessionLastsTheSessionLifetime(t *testing.T) {
	t.Parallel()

	tenant, err := domain.ParseTenantID(tenantA)
	if err != nil {
		t.Fatal(err)
	}
	session := domain.NewLoginSession(hashOf(t, opaqueA), tenant, anaID, startedAt)
	if !session.ActiveAt(startedAt.Add(domain.SessionLifetime-time.Second)) || session.ActiveAt(startedAt.Add(domain.SessionLifetime)) {
		t.Errorf("sessão vence em %s, quer %s depois do login", session.ExpiresAt, domain.SessionLifetime)
	}
}

func TestConsentCoversOnlyApprovedPermissions(t *testing.T) {
	t.Parallel()

	read, err := domain.ParseScope("invoices:read")
	if err != nil {
		t.Fatal(err)
	}
	both, err := domain.ParseScope("invoices:read invoices:write")
	if err != nil {
		t.Fatal(err)
	}
	consent := domain.Consent{Scope: read}
	if !consent.Covers(read) || !consent.Covers(domain.Scope{}) || consent.Covers(both) {
		t.Error("Covers errou o que já foi aprovado")
	}
	merged := consent.Including(both, startedAt)
	if merged.Scope.String() != "invoices:read invoices:write" || !merged.UpdatedAt.Equal(startedAt) || !merged.Covers(both) {
		t.Errorf("Including = %+v", merged)
	}
	if consent.Scope.String() != "invoices:read" {
		t.Error("Including alterou o consentimento original")
	}
}

func TestParseGrantTypeAcceptsAuthorizationCode(t *testing.T) {
	t.Parallel()

	if grant, err := domain.ParseGrantType("authorization_code"); err != nil || grant != domain.GrantAuthorizationCode {
		t.Errorf("ParseGrantType = %q, %v", grant, err)
	}
}
