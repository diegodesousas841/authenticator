package application_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// withCode leva um pedido até o código: ana aprova a SPA, e o código é
// opaque(4).
func withCode(t *testing.T) *authorizeDeps {
	t.Helper()
	d := awaitingConsent(t)
	if _, err := d.interaction(t, fakeUsers{}).AnswerConsent(t.Context(), application.AnswerConsentInput{
		Slug: "acme", Challenge: opaque(2), Accept: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.resumeWith(t, opaque(3)); err != nil {
		t.Fatal(err)
	}
	return d
}

type redeemDeps struct {
	clients   *fakeClients
	signer    *fakeSigner
	keys      *fakeKeys
	refresh   *fakeRefresh
	tokens    *fakeOpaqueTokens
	familyIDs fakeFamilyIDs
	idSigner  *fakeIDSigner
}

func (d *authorizeDeps) redeem(t *testing.T, r redeemDeps) *application.RedeemAuthorizationCode {
	t.Helper()
	deps := d.deps(t)
	return application.NewRedeemAuthorizationCode(application.AuthorizationCodeDeps{
		Tenants: deps.Tenants, Clients: r.clients, Directory: d.directory, Codes: d.codes,
		Keys: r.keys, IDs: fakeTokenIDs{}, Opener: fakeOpener{}, Signer: r.signer, Clock: d.clock, IssuerBase: deps.IssuerBase,
		Families: r.refresh, FamilyIDs: r.familyIDs, Tokens: r.tokens, IDSigner: r.idSigner,
	})
}

func newRedeemDeps(t *testing.T) redeemDeps {
	t.Helper()
	return redeemDeps{
		clients: newFakeClients(), signer: &fakeSigner{}, keys: newFakeKeys(storedKey(t, keyOne, fixedTime.Add(-time.Hour))),
		refresh: newFakeRefresh(), tokens: &fakeOpaqueTokens{next: refreshBase}, idSigner: &fakeIDSigner{},
	}
}

func redeemInput() application.AuthorizationCodeInput {
	return application.AuthorizationCodeInput{
		Slug: "acme", Credentials: application.ClientCredentials{ClientID: spaID},
		Code: opaque(4), RedirectURI: spaCallback, CodeVerifier: rfcVerifier,
	}
}

func TestRedeemIssuesTheUsersTokenToAPublicClient(t *testing.T) {
	t.Parallel()

	d, r := withCode(t), newRedeemDeps(t)
	out, err := d.redeem(t, r).Execute(t.Context(), redeemInput())
	if err != nil {
		t.Fatalf("Execute = %v", err)
	}
	if !strings.HasPrefix(out.AccessToken, keyOne+".") || out.TokenType != "Bearer" || out.Scope != "invoices:read" ||
		out.ExpiresIn != domain.AccessTokenLifetime {
		t.Errorf("Execute = %+v", out)
	}
	signed := r.signer.signed
	if signed.Subject != anaID || signed.ClientID != spaID || signed.Audience.String() != billingAPI || signed.Issuer.String() != acmeIssuerURL {
		t.Errorf("token assinado = %+v", signed)
	}
}

// refreshBase faz o primeiro refresh do redeem ser opaque(101), longe dos
// tokens do pedido.
const refreshBase = 100

// withRefresh dá à SPA o grant refresh_token.
func withRefresh(d *authorizeDeps) {
	d.directory.client.GrantTypes = []string{"authorization_code", "refresh_token"}
}

func TestRedeemOpensARefreshFamilyForAClientWithTheGrant(t *testing.T) {
	t.Parallel()

	d, r := withCode(t), newRedeemDeps(t)
	withRefresh(d)
	out, err := d.redeem(t, r).Execute(t.Context(), redeemInput())
	if err != nil {
		t.Fatalf("Execute = %v", err)
	}
	if out.RefreshToken != opaque(refreshBase+1) {
		t.Errorf("refresh_token = %q, quer %q", out.RefreshToken, opaque(refreshBase+1))
	}
	family, token, err := r.refresh.Find(t.Context(), mustTenantID(t, tenantA), opaqueHash(t, refreshBase+1))
	if err != nil {
		t.Fatalf("família não gravada: %v", err)
	}
	if family.ID.String() != familyOne || family.ClientID != spaID || family.UserID != anaID || family.Scope.String() != "invoices:read" ||
		family.Resource.String() != billingAPI || !family.ExpiresAt.Equal(fixedTime.Add(domain.RefreshFamilyLifetime)) || token.Used {
		t.Errorf("família = %+v, refresh = %+v", family, token)
	}
}

func TestRedeemWithoutTheRefreshGrantIssuesNoRefresh(t *testing.T) {
	t.Parallel()

	d, r := withCode(t), newRedeemDeps(t)
	out, err := d.redeem(t, r).Execute(t.Context(), redeemInput())
	if err != nil || out.RefreshToken != "" || len(r.refresh.families) != 0 {
		t.Errorf("Execute = %+v, %v; famílias %d", out, err, len(r.refresh.families))
	}
}

func TestRedeemSpendsTheCodeEvenOnAFailedAttempt(t *testing.T) {
	t.Parallel()

	d, r := withCode(t), newRedeemDeps(t)
	bad := redeemInput()
	bad.CodeVerifier = strings.Repeat("a", 43)
	if _, err := d.redeem(t, r).Execute(t.Context(), bad); !errors.Is(err, domain.ErrInvalidGrant) {
		t.Fatalf("Execute com verifier errado = %v, quer ErrInvalidGrant", err)
	}
	if _, err := d.redeem(t, r).Execute(t.Context(), redeemInput()); !errors.Is(err, domain.ErrInvalidGrant) {
		t.Errorf("o código serviu depois de uma tentativa errada: %v", err)
	}
}

func TestRedeemFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		change func(*application.AuthorizationCodeInput, *authorizeDeps, *redeemDeps)
		want   error
	}{
		{"tenant desconhecido", func(in *application.AuthorizationCodeInput, _ *authorizeDeps, _ *redeemDeps) { in.Slug = "globex" }, application.ErrTenantNotFound},
		{"client desconhecido", func(in *application.AuthorizationCodeInput, _ *authorizeDeps, _ *redeemDeps) {
			in.Credentials.ClientID = "outro"
		}, application.ErrInvalidClient},
		{"confidential sem segredo", func(_ *application.AuthorizationCodeInput, d *authorizeDeps, _ *redeemDeps) {
			d.directory.client.Type = "confidential"
		}, application.ErrInvalidClient},
		{"segredo errado", func(in *application.AuthorizationCodeInput, _ *authorizeDeps, _ *redeemDeps) {
			in.Credentials = application.ClientCredentials{ClientID: portalID, Secret: "x"}
		}, application.ErrInvalidClient},
		{"código de outro client", func(in *application.AuthorizationCodeInput, _ *authorizeDeps, r *redeemDeps) {
			in.Credentials = application.ClientCredentials{ClientID: portalID, Secret: portalSecret}
			r.clients.client.GrantTypes = []string{"authorization_code"}
		}, domain.ErrInvalidGrant},
		{"client sem o grant", func(_ *application.AuthorizationCodeInput, d *authorizeDeps, _ *redeemDeps) {
			d.directory.client.GrantTypes = []string{"client_credentials"}
		}, domain.ErrUnauthorizedClient},
		{"código desconhecido", func(in *application.AuthorizationCodeInput, _ *authorizeDeps, _ *redeemDeps) { in.Code = opaque(77) }, domain.ErrInvalidGrant},
		{"código malformado", func(in *application.AuthorizationCodeInput, _ *authorizeDeps, _ *redeemDeps) { in.Code = "x" }, domain.ErrInvalidGrant},
		{"outro redirect_uri", func(in *application.AuthorizationCodeInput, _ *authorizeDeps, _ *redeemDeps) {
			in.RedirectURI = "https://app.acme.com/outro"
		}, domain.ErrInvalidGrant},
		{"código vencido", func(_ *application.AuthorizationCodeInput, d *authorizeDeps, _ *redeemDeps) {
			d.clock.now = fixedTime.Add(domain.AuthorizationCodeLifetime)
		}, domain.ErrInvalidGrant},
		{"tenant sem chave", func(_ *application.AuthorizationCodeInput, _ *authorizeDeps, r *redeemDeps) { r.keys = newFakeKeys() }, application.ErrSigningKeyNotFound},
		{"falha ao assinar", func(_ *application.AuthorizationCodeInput, _ *authorizeDeps, r *redeemDeps) { r.signer.err = errBoom }, errBoom},
		{"falha ao gerar a família", func(_ *application.AuthorizationCodeInput, d *authorizeDeps, r *redeemDeps) {
			withRefresh(d)
			r.familyIDs.err = errBoom
		}, errBoom},
		{"falha ao gerar o refresh", func(_ *application.AuthorizationCodeInput, d *authorizeDeps, r *redeemDeps) {
			withRefresh(d)
			r.tokens.err = errBoom
		}, errBoom},
		{"falha ao gravar a família", func(_ *application.AuthorizationCodeInput, d *authorizeDeps, r *redeemDeps) {
			withRefresh(d)
			r.refresh.err = errBoom
		}, errBoom},
	}
	for _, tt := range tests {
		d, r := withCode(t), newRedeemDeps(t)
		in := redeemInput()
		tt.change(&in, d, &r)
		if _, err := d.redeem(t, r).Execute(t.Context(), in); !errors.Is(err, tt.want) {
			t.Errorf("%s: Execute = %v, quer %v", tt.name, err, tt.want)
		}
	}
}
