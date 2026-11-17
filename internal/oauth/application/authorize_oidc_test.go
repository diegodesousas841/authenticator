package application_test

import (
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// approveOn registra que ana aprovou scope para a SPA na API resource.
func (f *fakeConsents) approveOn(t *testing.T, resource, scope string) {
	t.Helper()
	parsed, err := domain.ParseResource([]string{resource})
	if err != nil {
		t.Fatal(err)
	}
	approved, err := domain.ParseScope(scope)
	if err != nil {
		t.Fatal(err)
	}
	f.byKey[consentKey(anaID, spaID, parsed)] = domain.Consent{UserID: anaID, ClientID: spaID, Resource: parsed, Scope: approved}
}

func TestAuthorizeOpenIDWithoutResourceIsForTheIssuer(t *testing.T) {
	t.Parallel()

	d := newAuthorizeDeps()
	d.sessions.withSession(t, 99, fixedTime.Add(-time.Hour))
	d.consents.approveOn(t, acmeIssuerURL, "openid profile")
	in := authorizeInput()
	in.Session, in.Resources, in.Scope, in.Nonce = opaque(99), nil, "openid profile invoices:read", "n-0S6"
	out := authorize(t, d, in)

	q := query(t, out.RedirectTo, spaCallback)
	code, ok := d.codes.byHash[opaqueHash(t, 2)]
	if q.Get("code") != opaque(2) || !ok {
		t.Fatalf("volta ao client = %s", out.RedirectTo)
	}
	if code.Resource.String() != acmeIssuerURL || code.Scope.String() != "openid profile" || code.Nonce.String() != "n-0S6" {
		t.Errorf("código gravado = %+v", code)
	}
	if d.permissions.last.UserID != "" {
		t.Errorf("o access foi consultado para o issuer: %+v", d.permissions.last)
	}
}

func TestAuthorizeOpenIDWithAnAPIKeepsTheDefaultPermissions(t *testing.T) {
	t.Parallel()

	d := newAuthorizeDeps()
	d.sessions.withSession(t, 99, fixedTime)
	d.consents.approveOn(t, billingAPI, "invoices:read openid email")
	in := authorizeInput()
	in.Session, in.Scope = opaque(99), "openid email"
	authorize(t, d, in)

	if got := d.permissions.last.Requested; !got.IsEmpty() {
		t.Errorf("o access recebeu %q como pedido, quer vazio para valer o padrão", got)
	}
	code, ok := d.codes.byHash[opaqueHash(t, 2)]
	if !ok || code.Scope.String() != "email invoices:read openid" || code.Resource.String() != billingAPI {
		t.Errorf("código gravado = %+v, %v", code, ok)
	}
}

func TestAuthorizeAsksConsentForTheOIDCScopes(t *testing.T) {
	t.Parallel()

	d := newAuthorizeDeps()
	d.sessions.withSession(t, 99, fixedTime)
	d.consents.approveOn(t, billingAPI, "invoices:read")
	in := authorizeInput()
	in.Session, in.Scope = opaque(99), "openid invoices:read"
	out := authorize(t, d, in)

	query(t, out.RedirectTo, "https://login.acme.com/consent")
	if req := d.requests.only(t); req.Granted.String() != "invoices:read openid" {
		t.Errorf("permissões a aprovar = %q", req.Granted)
	}
}

func TestAuthorizeReturnsAMalformedNonceToTheClient(t *testing.T) {
	t.Parallel()

	in := authorizeInput()
	in.Nonce = "a\nb"
	out := authorize(t, newAuthorizeDeps(), in)
	if q := query(t, out.RedirectTo, spaCallback); q.Get("error") != "invalid_request" {
		t.Errorf("volta ao client = %s, quer invalid_request", out.RedirectTo)
	}
}
