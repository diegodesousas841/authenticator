package application_test

import (
	"errors"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

const adminAudience = "https://authenticator/admin"

type adminFixture struct {
	verifier *fakeVerifier
	keys     *fakeKeys
	clock    *fakeClock
	slug     string
}

// newAdminFixture usa o tenant acme dos fakes como tenant de sistema, com um
// token do client portal para a API admin.
func newAdminFixture(t *testing.T) *adminFixture {
	t.Helper()
	return &adminFixture{
		verifier: &fakeVerifier{claims: application.AccessTokenClaims{
			ID: jtiOne, Issuer: acmeIssuerURL, Subject: portalID, Audience: adminAudience, ClientID: portalID, Scope: "admin:manage",
			IssuedAt: fixedTime, ExpiresAt: fixedTime.Add(domain.AccessTokenLifetime),
		}},
		keys:  newFakeKeys(storedKey(t, keyOne, fixedTime.Add(-time.Hour))),
		clock: &fakeClock{now: fixedTime.Add(time.Minute)},
		slug:  "acme",
	}
}

func (f *adminFixture) execute(t *testing.T, token string) (application.AdminAccessOutput, error) {
	t.Helper()
	base, err := domain.ParseIssuerBase("https://auth.acme.com")
	if err != nil {
		t.Fatal(err)
	}
	uc := application.NewAuthorizeAdmin(application.AuthorizeAdminDeps{
		Tenants: fakeTenants{}, Keys: f.keys, Verifier: f.verifier, Policy: mustPolicy(t), Clock: f.clock,
		IssuerBase: base, Slug: f.slug, Audience: adminAudience,
	})
	return uc.Execute(t.Context(), application.AdminAccessInput{AccessToken: token})
}

func TestAuthorizeAdminAcceptsATokenOfTheAdminAPIWithThePermission(t *testing.T) {
	t.Parallel()

	out, err := newAdminFixture(t).execute(t, jwtShaped)
	if err != nil || out != (application.AdminAccessOutput{Subject: portalID, ClientID: portalID}) {
		t.Errorf("Execute = %+v, %v", out, err)
	}
}

func TestAuthorizeAdminFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		token  string
		change func(*adminFixture)
		want   error
	}{
		{"sem token", "", func(*adminFixture) {}, application.ErrInvalidToken},
		{"assinatura inválida", "x", func(*adminFixture) {}, application.ErrInvalidToken},
		{"token vencido", jwtShaped, func(f *adminFixture) { f.clock.now = fixedTime.Add(domain.AccessTokenLifetime) }, application.ErrInvalidToken},
		{"token de outro tenant", jwtShaped, func(f *adminFixture) { f.verifier.claims.Issuer = "https://auth.acme.com/t/globex" }, application.ErrInvalidToken},
		{"token de outra API", jwtShaped, func(f *adminFixture) { f.verifier.claims.Audience = billingAPI }, application.ErrInvalidToken},
		{"sem a permissão", jwtShaped, func(f *adminFixture) { f.verifier.claims.Scope = "invoices:read" }, application.ErrInsufficientScope},
		{"sem o tenant de sistema", jwtShaped, func(f *adminFixture) { f.slug = "globex" }, application.ErrInvalidToken},
		{"falha ao ler as chaves", jwtShaped, func(f *adminFixture) { f.keys.readErr = errBoom }, errBoom},
	}
	for _, tt := range tests {
		f := newAdminFixture(t)
		tt.change(f)
		if _, err := f.execute(t, tt.token); !errors.Is(err, tt.want) {
			t.Errorf("%s: Execute = %v, quer %v", tt.name, err, tt.want)
		}
	}
}
