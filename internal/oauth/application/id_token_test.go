package application_test

import (
	"errors"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// fakeIDSigner assina id_tokens como "id.<kid>" e guarda o último.
type fakeIDSigner struct {
	err    error
	signed domain.IDToken
	calls  int
}

func (f *fakeIDSigner) SignIDToken(token domain.IDToken, key application.SignerKey) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	f.signed, f.calls = token, f.calls+1
	return "id." + key.ID.String(), nil
}

func mustScopeOf(t *testing.T, raw string) domain.Scope {
	t.Helper()
	scope, err := domain.ParseScope(raw)
	if err != nil {
		t.Fatal(err)
	}
	return scope
}

// withOpenIDCode é o código de withCode, agora com openid e o nonce n-0S6.
func withOpenIDCode(t *testing.T) *authorizeDeps {
	t.Helper()
	d := withCode(t)
	code := d.codes.byHash[opaqueHash(t, 4)]
	nonce, err := domain.ParseNonce("n-0S6")
	if err != nil {
		t.Fatal(err)
	}
	code.Scope, code.Nonce = mustScopeOf(t, "invoices:read openid"), nonce
	d.codes.byHash[code.Hash] = code
	return d
}

func TestRedeemWithOpenIDSignsTheIDToken(t *testing.T) {
	t.Parallel()

	d, r := withOpenIDCode(t), newRedeemDeps(t)
	out, err := d.redeem(t, r).Execute(t.Context(), redeemInput())
	if err != nil {
		t.Fatalf("Execute = %v", err)
	}
	if out.IDToken != "id."+keyOne || out.Scope != "invoices:read openid" {
		t.Errorf("Execute = %+v", out)
	}
	login := r.idSigner.signed
	if login.Subject != anaID || login.Audience != spaID || login.Nonce.String() != "n-0S6" || login.Issuer.String() != acmeIssuerURL ||
		!login.IssuedAt.Equal(fixedTime) {
		t.Errorf("id_token = %+v", login)
	}
}

func TestRedeemWithoutOpenIDSignsNoIDToken(t *testing.T) {
	t.Parallel()

	d, r := withCode(t), newRedeemDeps(t)
	out, err := d.redeem(t, r).Execute(t.Context(), redeemInput())
	if err != nil || out.IDToken != "" || r.idSigner.calls != 0 {
		t.Errorf("Execute = %+v, %v; %d id_tokens", out, err, r.idSigner.calls)
	}
}

func TestRedeemFailsWhenTheIDTokenCannotBeSigned(t *testing.T) {
	t.Parallel()

	d, r := withOpenIDCode(t), newRedeemDeps(t)
	r.idSigner.err = errBoom
	if _, err := d.redeem(t, r).Execute(t.Context(), redeemInput()); !errors.Is(err, errBoom) {
		t.Errorf("Execute = %v, quer errBoom", err)
	}
}

func TestRefreshOfAnOpenIDFamilySignsAnIDTokenWithoutNonce(t *testing.T) {
	t.Parallel()

	f := newRefreshFixture(t)
	f.family.Scope = mustScopeOf(t, "invoices:read invoices:write openid")
	if err := f.refresh.Open(t.Context(), f.family, f.family.Issue(opaqueHash(t, 1), fixedTime)); err != nil {
		t.Fatal(err)
	}
	out, err := f.useCase(t).Execute(t.Context(), refreshInput())
	if err != nil {
		t.Fatalf("Execute = %v", err)
	}
	if out.IDToken != "id."+keyOne || out.Scope != "invoices:read openid" {
		t.Errorf("Execute = %+v", out)
	}
	login := f.idSigner.signed
	if login.Nonce.String() != "" || login.Subject != anaID || !login.AuthTime.Equal(fixedTime) {
		t.Errorf("id_token = %+v", login)
	}
	if got := f.permissions.last.Requested.String(); got != "invoices:read invoices:write" {
		t.Errorf("o access recebeu %q, quer só as permissões", got)
	}
}

func TestRefreshOfAnIssuerFamilyDoesNotAskTheAccess(t *testing.T) {
	t.Parallel()

	f := newRefreshFixture(t)
	issuer, err := domain.ParseResource([]string{acmeIssuerURL})
	if err != nil {
		t.Fatal(err)
	}
	f.family.Resource, f.family.Scope = issuer, mustScopeOf(t, "openid profile")
	if err := f.refresh.Open(t.Context(), f.family, f.family.Issue(opaqueHash(t, 1), fixedTime)); err != nil {
		t.Fatal(err)
	}
	f.permissions.err = errors.New("o access não deveria ser consultado")
	out, err := f.useCase(t).Execute(t.Context(), refreshInput())
	if err != nil || out.Scope != "openid profile" || out.IDToken == "" {
		t.Errorf("Execute = %+v, %v", out, err)
	}
	if aud := f.signer.signed.Audience.String(); aud != acmeIssuerURL {
		t.Errorf("aud = %q, quer o issuer", aud)
	}
}
